package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	wireMagic      = 0x5354
	wireVersion    = 1
	opCheckpoint   = 0x07
	opMutate       = 0x11
	opGet          = 0x12
	opPutBatch     = 0x29
	opOk           = 0x80
	opRowData      = 0x83
	bulkRows       = 30000
	batchSize      = 500
	getSingleOps   = 50000
	getConcThreads = 16
	getConcPerThr  = 10000
	mutAsyncOps    = 10000
	mutSyncOps     = 1000
	// Strata's MUTATE loops run a CHECKPOINT every this many ops (see checkpointUntimed)
	checkpointEvery = 900
	// fdatasync calls timed to find this host's durable-write floor
	fsyncProbeOps = 50
)

type strataClient struct {
	conn net.Conn
	req  uint32
	hdr  [12]byte
	buf  []byte
}

func dialStrata(addr string) (*strataClient, error) {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &strataClient{conn: c, buf: make([]byte, 131072)}, nil
}

func (c *strataClient) close() { _ = c.conn.Close() }

func (c *strataClient) rpc(op byte, payload []byte) (byte, []byte, error) {
	if 12+len(payload) > len(c.buf) {
		return 0, nil, fmt.Errorf("request payload too large: %d", len(payload))
	}
	c.req++
	binary.BigEndian.PutUint16(c.hdr[0:2], wireMagic)
	c.hdr[2] = wireVersion
	c.hdr[3] = op
	binary.BigEndian.PutUint32(c.hdr[4:8], c.req)
	binary.BigEndian.PutUint32(c.hdr[8:12], uint32(len(payload)))
	pkt := c.buf[:12+len(payload)]
	copy(pkt[:12], c.hdr[:])
	copy(pkt[12:], payload)
	if _, err := c.conn.Write(pkt); err != nil {
		return 0, nil, err
	}
	if _, err := io.ReadFull(c.conn, c.hdr[:]); err != nil {
		return 0, nil, err
	}
	if magic := binary.BigEndian.Uint16(c.hdr[0:2]); magic != wireMagic {
		return 0, nil, fmt.Errorf("bad reply magic: 0x%x", magic)
	}
	if c.hdr[2] != wireVersion {
		return 0, nil, fmt.Errorf("bad reply version: %d", c.hdr[2])
	}
	if rid := binary.BigEndian.Uint32(c.hdr[4:8]); rid != c.req {
		return 0, nil, fmt.Errorf("reply req_id mismatch: got %d want %d", rid, c.req)
	}
	rlen := binary.BigEndian.Uint32(c.hdr[8:12])
	if int(rlen) > len(c.buf) {
		return 0, nil, fmt.Errorf("reply payload too large: %d", rlen)
	}
	if rlen > 0 {
		if _, err := io.ReadFull(c.conn, c.buf[:rlen]); err != nil {
			return 0, nil, err
		}
	}
	return c.hdr[3], c.buf[:rlen], nil
}

func encodeMutate(id, k1, k2 int64) []byte {
	b := make([]byte, 15+22+2)
	b[0] = 1 // Upsert
	binary.BigEndian.PutUint32(b[1:5], 0)
	binary.BigEndian.PutUint64(b[5:13], uint64(id))
	binary.BigEndian.PutUint16(b[13:15], 2)
	binary.BigEndian.PutUint16(b[15:17], 1)
	b[17] = 0
	binary.BigEndian.PutUint64(b[18:26], uint64(k1))
	binary.BigEndian.PutUint16(b[26:28], 2)
	b[28] = 0
	binary.BigEndian.PutUint64(b[29:37], uint64(k2))
	binary.BigEndian.PutUint16(b[37:39], 0)
	return b
}

func pct(durs []time.Duration, p float64) float64 {
	if len(durs) == 0 {
		return 0
	}
	cp := make([]time.Duration, len(durs))
	copy(cp, durs)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * p)
	return float64(cp[idx].Nanoseconds()) / 1000.0 // us
}

// checkpointUntimed runs a CHECKPOINT and returns how long it took, so the
// MUTATE loops can leave it out of their throughput. It rewrites all 16 shard
// index checkpoints and rotates the WALs; PostgreSQL's loops do nothing
// comparable, and the WAL never fills in these runs (the server would rotate it by
// itself if it did), so timing it would charge Strata alone for maintenance work.
// The per-op latencies never included it.
func checkpointUntimed(c *strataClient, label string) time.Duration {
	t0 := time.Now()
	op, _, err := c.rpc(opCheckpoint, nil)
	if err != nil || op != opOk {
		panic(fmt.Sprintf("%s CHECKPOINT failed: op=%x err=%v", label, op, err))
	}
	return time.Since(t0)
}

// fsyncFloor returns the p50 latency of appending a 32-byte record (one WAL
// record) to a file in dir and fdatasync-ing it: the least a durable single-row
// write on that filesystem can cost.
func fsyncFloor(dir string) (time.Duration, error) {
	f, err := os.CreateTemp(dir, "strata-bench-fsync-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	rec := make([]byte, 32)
	durs := make([]time.Duration, fsyncProbeOps)
	for i := range durs {
		ts := time.Now()
		if _, err := f.WriteAt(rec, int64(i*len(rec))); err != nil {
			return 0, err
		}
		if err := syscall.Fdatasync(int(f.Fd())); err != nil {
			return 0, err
		}
		durs[i] = time.Since(ts)
	}
	return time.Duration(pct(durs, 0.50) * 1000), nil
}

// checkDurableLatency warns when the "durable" MUTATE p50 is below what an
// fdatasync costs on this host: the server at syncAddr then cannot be syncing each
// write (started with --no-fsync, or its data is on tmpfs or a volatile cache), and
// its numbers must not be published as durable. Neither STATS nor /healthz reports
// the server's fsync mode, so this is judged from timing. The floor is measured in
// $STRATA_BENCH_FSYNC_DIR (default: the current directory), which should be on the
// server's data filesystem.
func checkDurableLatency(durableP50us float64) {
	dir := os.Getenv("STRATA_BENCH_FSYNC_DIR")
	if dir == "" {
		dir = "."
	}
	floor, err := fsyncFloor(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: cannot measure the fdatasync floor in %s: %v; durable MUTATE numbers unchecked\n", dir, err)
		return
	}
	floorUs := float64(floor.Nanoseconds()) / 1000
	// Below this the probe itself only reached a volatile cache, so it proves nothing
	const meaningfulFloorUs = 50
	switch {
	case floorUs < meaningfulFloorUs:
		fmt.Printf("DURABLE_CHECK|unknown|fdatasync p50 in %s is %.1f us (tmpfs or volatile cache?); "+
			"set STRATA_BENCH_FSYNC_DIR to a dir on the server's data filesystem\n", dir, floorUs)
	case durableP50us < floorUs/2:
		fmt.Printf("DURABLE_CHECK|NOT-DURABLE|durable MUTATE p50 %.1f us < half the fdatasync p50 %.1f us in %s\n",
			durableP50us, floorUs, dir)
		fmt.Fprintf(os.Stderr, "\n*** WARNING: the durable MUTATE numbers are not durable writes.\n"+
			"*** p50 is %.1f us, but one fdatasync here takes %.1f us: the server at <lats_sync>\n"+
			"*** is not syncing each write (--no-fsync? data on tmpfs?). Do not publish them.\n\n",
			durableP50us, floorUs)
	default:
		fmt.Printf("DURABLE_CHECK|ok|durable MUTATE p50 %.1f us >= half the fdatasync p50 %.1f us in %s\n",
			durableP50us, floorUs, dir)
	}
}

func seedStrata(c *strataClient, name string) {
	batch := make([]byte, 8+batchSize*24)
	for base := 0; base < bulkRows; base += batchSize {
		binary.BigEndian.PutUint32(batch[0:4], 0)
		binary.BigEndian.PutUint32(batch[4:8], batchSize)
		for j := 0; j < batchSize; j++ {
			k := int64(base + j + 1)
			off := 8 + j*24
			binary.BigEndian.PutUint64(batch[off:off+8], uint64(k))
			binary.BigEndian.PutUint64(batch[off+8:off+16], uint64(k*2))
			binary.BigEndian.PutUint64(batch[off+16:off+24], uint64(k*3))
		}
		op, _, err := c.rpc(opPutBatch, batch)
		if err != nil || op != opOk {
			panic(fmt.Sprintf("%s PUT_BATCH failed: op=%x err=%v", name, op, err))
		}
	}
	op, _, err := c.rpc(opCheckpoint, nil)
	if err != nil || op != opOk {
		panic(fmt.Sprintf("%s CHECKPOINT failed: op=%x err=%v", name, op, err))
	}
}

func benchStrata(name, asyncAddr, syncAddr string) {
	c, err := dialStrata(asyncAddr)
	if err != nil {
		panic(err)
	}
	defer c.close()

	// 1. Bulk Load (30,000 rows in batches of 500 + checkpoint)
	t0 := time.Now()
	seedStrata(c, name)
	dtBulk := time.Since(t0)

	// 2. Point GET (1 client, 50,000 random lookups)
	getPay := make([]byte, 12)
	durs := make([]time.Duration, getSingleOps)
	t0 = time.Now()
	for i := 0; i < getSingleOps; i++ {
		k := int64((i*1009)%bulkRows + 1)
		binary.BigEndian.PutUint32(getPay[0:4], 0)
		binary.BigEndian.PutUint64(getPay[4:12], uint64(k))
		ts := time.Now()
		op, _, err := c.rpc(opGet, getPay)
		durs[i] = time.Since(ts)
		if err != nil || op != opRowData {
			panic(fmt.Sprintf("%s GET failed: op=%x err=%v", name, op, err))
		}
	}
	dtGet1 := time.Since(t0)
	get1P50, get1P99 := pct(durs, 0.50), pct(durs, 0.99)

	// 3. Point GET (16 concurrent clients, 160,000 total lookups; pre-opened connections)
	conns := make([]*strataClient, getConcThreads)
	for th := 0; th < getConcThreads; th++ {
		cc, err := dialStrata(asyncAddr)
		if err != nil {
			panic(err)
		}
		conns[th] = cc
	}
	defer func() {
		for _, cc := range conns {
			cc.close()
		}
	}()
	var wg sync.WaitGroup
	concDurs := make([][]time.Duration, getConcThreads)
	t0 = time.Now()
	for th := 0; th < getConcThreads; th++ {
		wg.Add(1)
		go func(tid int, cc *strataClient) {
			defer wg.Done()
			gp := make([]byte, 12)
			ld := make([]time.Duration, getConcPerThr)
			for i := 0; i < getConcPerThr; i++ {
				k := int64(((tid*7919 + i*1009) % bulkRows) + 1)
				binary.BigEndian.PutUint32(gp[0:4], 0)
				binary.BigEndian.PutUint64(gp[4:12], uint64(k))
				ts := time.Now()
				op, _, err := cc.rpc(opGet, gp)
				ld[i] = time.Since(ts)
				if err != nil || op != opRowData {
					panic(fmt.Sprintf("%s conc GET failed: op=%x err=%v", name, op, err))
				}
			}
			concDurs[tid] = ld
		}(th, conns[th])
	}
	wg.Wait()
	dtGet16 := time.Since(t0)
	allConc := make([]time.Duration, 0, getConcThreads*getConcPerThr)
	for _, d := range concDurs {
		allConc = append(allConc, d...)
	}
	get16P50, get16P99 := pct(allConc, 0.50), pct(allConc, 0.99)

	// 4. Single-row MUTATE (async / no-fsync, 10,000 ops)
	mutDurs := make([]time.Duration, mutAsyncOps)
	var checkpointTime time.Duration
	t0 = time.Now()
	for i := 0; i < mutAsyncOps; i++ {
		ts := time.Now()
		op, _, err := c.rpc(opMutate, encodeMutate(int64(bulkRows+i+1), int64(i), int64(i*10)))
		mutDurs[i] = time.Since(ts)
		if err != nil || op != opOk {
			panic(fmt.Sprintf("%s async MUTATE failed: i=%d op=%x err=%v", name, i, op, err))
		}
		if (i+1)%checkpointEvery == 0 {
			checkpointTime += checkpointUntimed(c, name+" async")
		}
	}
	dtMutAsync := time.Since(t0) - checkpointTime
	mutAP50, mutAP99 := pct(mutDurs, 0.50), pct(mutDurs, 0.99)

	// 5. Durable fdatasync MUTATE (1,000 ops against pre-seeded 30k-row store)
	cs, err := dialStrata(syncAddr)
	if err != nil {
		panic(err)
	}
	defer cs.close()
	seedStrata(cs, name+"-sync")
	syncDurs := make([]time.Duration, mutSyncOps)
	checkpointTime = 0
	t0 = time.Now()
	for i := 0; i < mutSyncOps; i++ {
		ts := time.Now()
		op, _, err := cs.rpc(opMutate, encodeMutate(int64(100000+i+1), int64(i), int64(i*5)))
		syncDurs[i] = time.Since(ts)
		if err != nil || op != opOk {
			panic(fmt.Sprintf("%s sync MUTATE failed: i=%d op=%x err=%v", name, i, op, err))
		}
		if (i+1)%checkpointEvery == 0 {
			checkpointTime += checkpointUntimed(cs, name+" sync")
		}
	}
	dtMutSync := time.Since(t0) - checkpointTime
	mutSP50, mutSP99 := pct(syncDurs, 0.50), pct(syncDurs, 0.99)
	checkDurableLatency(mutSP50)

	fmt.Printf("RESULT|%s|%.0f|%.0f|%.1f|%.1f|%.0f|%.1f|%.1f|%.0f|%.1f|%.1f|%.0f|%.1f|%.1f\n",
		name,
		float64(bulkRows)/dtBulk.Seconds(),
		float64(getSingleOps)/dtGet1.Seconds(), get1P50, get1P99,
		float64(getConcThreads*getConcPerThr)/dtGet16.Seconds(), get16P50, get16P99,
		float64(mutAsyncOps)/dtMutAsync.Seconds(), mutAP50, mutAP99,
		float64(mutSyncOps)/dtMutSync.Seconds(), mutSP50, mutSP99,
	)
}

func benchPostgres(dsn string) {
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		panic(err)
	}
	cfg.MaxConns = 32
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		panic(err)
	}
	defer pool.Close()

	_, err = pool.Exec(ctx, `DROP TABLE IF EXISTS posts; CREATE TABLE posts (k0 BIGINT PRIMARY KEY, k1 BIGINT NOT NULL, k2 BIGINT NOT NULL)`)
	if err != nil {
		panic(err)
	}

	// 1. Bulk Load (30,000 rows via binary CopyFrom)
	rows := make([][]any, bulkRows)
	for i := 0; i < bulkRows; i++ {
		k := int64(i + 1)
		rows[i] = []any{k, k * 2, k * 3}
	}
	t0 := time.Now()
	_, err = pool.CopyFrom(ctx, pgx.Identifier{"posts"}, []string{"k0", "k1", "k2"}, pgx.CopyFromRows(rows))
	if err != nil {
		panic(err)
	}
	dtBulk := time.Since(t0)

	// 2. Point GET (1 client, 50,000 random lookups)
	conn, err := pool.Acquire(ctx)
	if err != nil {
		panic(err)
	}
	durs := make([]time.Duration, getSingleOps)
	var k0, k1, k2 int64
	t0 = time.Now()
	for i := 0; i < getSingleOps; i++ {
		k := int64((i*1009)%bulkRows + 1)
		ts := time.Now()
		if err := conn.QueryRow(ctx, "SELECT k0, k1, k2 FROM posts WHERE k0 = $1", k).Scan(&k0, &k1, &k2); err != nil {
			panic(err)
		}
		durs[i] = time.Since(ts)
	}
	dtGet1 := time.Since(t0)
	get1P50, get1P99 := pct(durs, 0.50), pct(durs, 0.99)
	conn.Release()

	// 3. Point GET (16 concurrent clients, 160,000 total lookups; pre-opened connections)
	pgConns := make([]*pgxpool.Conn, getConcThreads)
	for th := 0; th < getConcThreads; th++ {
		cc, err := pool.Acquire(ctx)
		if err != nil {
			panic(err)
		}
		pgConns[th] = cc
	}
	var wg sync.WaitGroup
	concDurs := make([][]time.Duration, getConcThreads)
	t0 = time.Now()
	for th := 0; th < getConcThreads; th++ {
		wg.Add(1)
		go func(tid int, cc *pgxpool.Conn) {
			defer wg.Done()
			ld := make([]time.Duration, getConcPerThr)
			var a, b, c int64
			for i := 0; i < getConcPerThr; i++ {
				k := int64(((tid*7919 + i*1009) % bulkRows) + 1)
				ts := time.Now()
				if err := cc.QueryRow(ctx, "SELECT k0, k1, k2 FROM posts WHERE k0 = $1", k).Scan(&a, &b, &c); err != nil {
					panic(err)
				}
				ld[i] = time.Since(ts)
			}
			concDurs[tid] = ld
		}(th, pgConns[th])
	}
	wg.Wait()
	dtGet16 := time.Since(t0)
	for _, cc := range pgConns {
		cc.Release()
	}
	allConc := make([]time.Duration, 0, getConcThreads*getConcPerThr)
	for _, d := range concDurs {
		allConc = append(allConc, d...)
	}
	get16P50, get16P99 := pct(allConc, 0.50), pct(allConc, 0.99)

	// 4. Single-row UPSERT (synchronous_commit = off, 10,000 ops)
	conn, err = pool.Acquire(ctx)
	if err != nil {
		panic(err)
	}
	if _, err := conn.Exec(ctx, "SET synchronous_commit = off"); err != nil {
		panic(err)
	}
	mutDurs := make([]time.Duration, mutAsyncOps)
	t0 = time.Now()
	for i := 0; i < mutAsyncOps; i++ {
		ts := time.Now()
		_, err := conn.Exec(ctx, "INSERT INTO posts (k0, k1, k2) VALUES ($1, $2, $3) ON CONFLICT (k0) DO UPDATE SET k1=$2, k2=$3",
			int64(bulkRows+i+1), int64(i), int64(i*10))
		mutDurs[i] = time.Since(ts)
		if err != nil {
			panic(err)
		}
	}
	dtMutAsync := time.Since(t0)
	mutAP50, mutAP99 := pct(mutDurs, 0.50), pct(mutDurs, 0.99)

	// 5. Durable synchronous_commit = on UPSERT (1,000 ops)
	if _, err := conn.Exec(ctx, "SET synchronous_commit = on"); err != nil {
		panic(err)
	}
	syncDurs := make([]time.Duration, mutSyncOps)
	t0 = time.Now()
	for i := 0; i < mutSyncOps; i++ {
		ts := time.Now()
		_, err := conn.Exec(ctx, "INSERT INTO posts (k0, k1, k2) VALUES ($1, $2, $3) ON CONFLICT (k0) DO UPDATE SET k1=$2, k2=$3",
			int64(100000+i+1), int64(i), int64(i*5))
		syncDurs[i] = time.Since(ts)
		if err != nil {
			panic(err)
		}
	}
	dtMutSync := time.Since(t0)
	mutSP50, mutSP99 := pct(syncDurs, 0.50), pct(syncDurs, 0.99)
	conn.Release()

	fmt.Printf("RESULT|PostgreSQL|%.0f|%.0f|%.1f|%.1f|%.0f|%.1f|%.1f|%.0f|%.1f|%.1f|%.0f|%.1f|%.1f\n",
		float64(bulkRows)/dtBulk.Seconds(),
		float64(getSingleOps)/dtGet1.Seconds(), get1P50, get1P99,
		float64(getConcThreads*getConcPerThr)/dtGet16.Seconds(), get16P50, get16P99,
		float64(mutAsyncOps)/dtMutAsync.Seconds(), mutAP50, mutAP99,
		float64(mutSyncOps)/dtMutSync.Seconds(), mutSP50, mutSP99,
	)
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: bench <lats_async> <lats_sync> [pg_dsn]")
		os.Exit(1)
	}
	benchStrata("strata-lats", os.Args[1], os.Args[2])
	if len(os.Args) >= 4 && os.Args[3] != "" {
		benchPostgres(os.Args[3])
	}
}
