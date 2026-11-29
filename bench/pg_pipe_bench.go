//go:build ignore

package main

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

func runPipe(label, dsn string) {
	ctx := context.Background()
	const threads = 16
	const pipe = 64
	const rounds = 200 // 16 * 64 * 200 = 204,800 pipelined GETs
	const nRows = 30000

	// Ensure table + 30k rows exist
	seedConn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		fmt.Printf("%s: connect err: %v\n", label, err)
		return
	}
	if _, err := seedConn.Exec(ctx, `CREATE TABLE IF NOT EXISTS strata_pipe_bench (k0 BIGINT PRIMARY KEY, k1 BIGINT NOT NULL, k2 BIGINT NOT NULL)`); err != nil {
		panic(err)
	}
	var cnt int64
	if err := seedConn.QueryRow(ctx, `SELECT count(*) FROM strata_pipe_bench`).Scan(&cnt); err != nil {
		panic(err)
	}
	if cnt < nRows {
		if _, err := seedConn.Exec(ctx, `TRUNCATE strata_pipe_bench`); err != nil {
			panic(err)
		}
		if _, err := seedConn.Exec(ctx, `INSERT INTO strata_pipe_bench SELECT g, g*2, g*3 FROM generate_series(1, 30000) g`); err != nil {
			panic(err)
		}
	}
	seedConn.Close(ctx)

	conns := make([]*pgx.Conn, threads)
	for i := 0; i < threads; i++ {
		c, err := pgx.Connect(ctx, dsn)
		if err != nil {
			panic(err)
		}
		if _, err := c.Prepare(ctx, "get_row", "SELECT k0, k1, k2 FROM strata_pipe_bench WHERE k0 = $1"); err != nil {
			panic(err)
		}
		conns[i] = c
	}
	defer func() {
		for _, c := range conns {
			c.Close(ctx)
		}
	}()

	var wg sync.WaitGroup
	t0 := time.Now()
	for th := 0; th < threads; th++ {
		wg.Add(1)
		go func(tid int, c *pgx.Conn) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				b := &pgx.Batch{}
				for j := 0; j < pipe; j++ {
					k := int64(((tid*7919 + (r*pipe+j)*1009) % nRows) + 1)
					b.Queue("get_row", k)
				}
				br := c.SendBatch(ctx, b)
				for j := 0; j < pipe; j++ {
					var k0, k1, k2 int64
					if err := br.QueryRow().Scan(&k0, &k1, &k2); err != nil {
						panic(err)
					}
				}
				if err := br.Close(); err != nil {
					panic(err)
				}
			}
		}(th, conns[th])
	}
	wg.Wait()
	dt := time.Since(t0)
	total := float64(threads * pipe * rounds)
	fmt.Printf("  PostgreSQL 17.11 %-28s: %10.0f ops/s (%.2f ms for %.0f ops)\n",
		label, total/dt.Seconds(), dt.Seconds()*1000, total)
}

func runUnpipelinedAndMutate(dsn string) {
	ctx := context.Background()
	const threads = 16
	const perThr = 5000
	const nRows = 30000

	conns := make([]*pgx.Conn, threads)
	for i := 0; i < threads; i++ {
		c, err := pgx.Connect(ctx, dsn)
		if err != nil {
			panic(err)
		}
		if _, err := c.Prepare(ctx, "get_row", "SELECT k0, k1, k2 FROM strata_pipe_bench WHERE k0 = $1"); err != nil {
			panic(err)
		}
		conns[i] = c
	}
	defer func() {
		for _, c := range conns {
			c.Close(ctx)
		}
	}()

	var wg sync.WaitGroup
	t0 := time.Now()
	for th := 0; th < threads; th++ {
		wg.Add(1)
		go func(tid int, c *pgx.Conn) {
			defer wg.Done()
			for i := 0; i < perThr; i++ {
				k := int64(((tid*7919 + i*1009) % nRows) + 1)
				var k0, k1, k2 int64
				if err := c.QueryRow(ctx, "get_row", k).Scan(&k0, &k1, &k2); err != nil {
					panic(err)
				}
			}
		}(th, conns[th])
	}
	wg.Wait()
	dt := time.Since(t0)
	fmt.Printf("  PostgreSQL 17.11 %-28s: %10.0f ops/s (%.2f ms for %d ops)\n",
		"16-client unpipelined GET", float64(threads*perThr)/dt.Seconds(), dt.Seconds()*1000, threads*perThr)

	mc, err := pgx.Connect(ctx, dsn)
	if err != nil {
		panic(err)
	}
	defer mc.Close(ctx)
	_, err = mc.Prepare(ctx, "upsert_row", "INSERT INTO strata_pipe_bench (k0, k1, k2) VALUES ($1, $2, $3) ON CONFLICT (k0) DO UPDATE SET k1 = EXCLUDED.k1, k2 = EXCLUDED.k2")
	if err != nil {
		panic(err)
	}
	const mutOps = 10000
	t1 := time.Now()
	for i := 0; i < mutOps; i++ {
		k := int64((i % nRows) + 1)
		if _, err := mc.Exec(ctx, "upsert_row", k, k*2+int64(i), k*3); err != nil {
			panic(err)
		}
	}
	dt1 := time.Since(t1)
	fmt.Printf("  PostgreSQL 17.11 %-28s: %10.0f ops/s (%.2f ms for %d ops)\n",
		"Single-conn MUTATE (prepared)", float64(mutOps)/dt1.Seconds(), dt1.Seconds()*1000, mutOps)
}

func main() {
	if len(os.Args) == 2 {
		fmt.Fprintln(os.Stderr, "usage: pg_pipe_bench [unix_dsn tcp_dsn]")
		os.Exit(1)
	}
	if len(os.Args) >= 3 {
		runPipe("Pipelined GET (AF_UNIX)", os.Args[1])
		runPipe("Pipelined GET (AF_INET TCP)", os.Args[2])
		runUnpipelinedAndMutate(os.Args[2])
		return
	}
	user := os.Getenv("USER")
	if user == "" {
		user = "pavel"
	}
	runPipe("Pipelined GET (AF_UNIX)", "postgres://"+user+"@/postgres?host=/tmp")
	runPipe("Pipelined GET (AF_INET TCP)", "postgres://"+user+"@127.0.0.1:5432/postgres?sslmode=disable")
}
