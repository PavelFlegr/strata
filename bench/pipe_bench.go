//go:build ignore

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	pMagic   = 0x5354
	pVer     = 1
	pOpMut   = 0x11
	pOpGet   = 0x12
	pOpBatch = 0x29
	pOpOk    = 0x80
	pOpRow   = 0x83
)

func dialTCP(addr string) *net.TCPConn {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		panic(err)
	}
	tc := c.(*net.TCPConn)
	_ = tc.SetNoDelay(true)
	return tc
}

func readReply(c *net.TCPConn, hdr *[12]byte, body []byte) (byte, uint32) {
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		panic(err)
	}
	if magic := binary.BigEndian.Uint16(hdr[0:2]); magic != pMagic {
		panic(fmt.Sprintf("bad reply magic: 0x%x", magic))
	}
	rlen := binary.BigEndian.Uint32(hdr[8:12])
	if int(rlen) > len(body) {
		panic(fmt.Sprintf("reply payload too large: %d > %d", rlen, len(body)))
	}
	if rlen > 0 {
		if _, err := io.ReadFull(c, body[:rlen]); err != nil {
			panic(err)
		}
	}
	return hdr[3], rlen
}

func seedRows(addr string, n int) {
	c := dialTCP(addr)
	defer c.Close()
	batch := make([]byte, 12+8+500*24)
	var hdr [12]byte
	var rep [64]byte
	rid := uint32(1)
	for base := 0; base < n; base += 500 {
		binary.BigEndian.PutUint16(batch[0:2], pMagic)
		batch[2] = pVer
		batch[3] = pOpBatch
		binary.BigEndian.PutUint32(batch[4:8], rid)
		binary.BigEndian.PutUint32(batch[8:12], 8+500*24)
		binary.BigEndian.PutUint32(batch[12:16], 0)
		binary.BigEndian.PutUint32(batch[16:20], 500)
		for j := 0; j < 500; j++ {
			k := int64(base + j + 1)
			off := 20 + j*24
			binary.BigEndian.PutUint64(batch[off:off+8], uint64(k))
			binary.BigEndian.PutUint64(batch[off+8:off+16], uint64(k*2))
			binary.BigEndian.PutUint64(batch[off+16:off+24], uint64(k*3))
		}
		if _, err := c.Write(batch); err != nil {
			panic(err)
		}
		op, _ := readReply(c, &hdr, rep[:])
		if op != pOpOk {
			panic(fmt.Sprintf("seed PUT_BATCH failed: op=0x%x", op))
		}
		rid++
	}
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: pipe_bench <async_addr> <sync_addr>")
		os.Exit(1)
	}
	asyncAddr := os.Args[1]
	syncAddr := os.Args[2]
	nRows := 30000
	seedRows(asyncAddr, nRows)

	// 1. 16-client UNPIPELINED concurrent GETs (160,000 ops)
	{
		const threads = 16
		const perThr = 10000
		conns := make([]*net.TCPConn, threads)
		for th := 0; th < threads; th++ {
			conns[th] = dialTCP(asyncAddr)
		}
		var wg sync.WaitGroup
		t0 := time.Now()
		for th := 0; th < threads; th++ {
			wg.Add(1)
			go func(tid int, c *net.TCPConn) {
				defer wg.Done()
				var pkt [24]byte
				var hdr [12]byte
				var body [64]byte
				for i := 0; i < perThr; i++ {
					k := int64(((tid*7919 + i*1009) % nRows) + 1)
					binary.BigEndian.PutUint16(pkt[0:2], pMagic)
					pkt[2] = pVer
					pkt[3] = pOpGet
					binary.BigEndian.PutUint32(pkt[4:8], uint32(i+1))
					binary.BigEndian.PutUint32(pkt[8:12], 12)
					binary.BigEndian.PutUint32(pkt[12:16], 0)
					binary.BigEndian.PutUint64(pkt[16:24], uint64(k))
					if _, err := c.Write(pkt[:]); err != nil {
						panic(err)
					}
					op, _ := readReply(c, &hdr, body[:])
					if op != pOpRow {
						panic(fmt.Sprintf("bad reply: op=0x%x", op))
					}
				}
			}(th, conns[th])
		}
		wg.Wait()
		dt := time.Since(t0)
		for _, c := range conns {
			_ = c.Close()
		}
		fmt.Printf("  16-Client Concurrent GET (unpipelined):  %10.0f ops/s (%.2f ms)\n",
			float64(threads*perThr)/dt.Seconds(), dt.Seconds()*1000)
	}

	// 2. 16-client PIPELINED (depth=64) GETs (1,600,000 ops!)
	{
		const threads = 16
		const pipe = 64
		const rounds = 1562 // 16 * 64 * 1562 = 1,599,488 ops
		conns := make([]*net.TCPConn, threads)
		for th := 0; th < threads; th++ {
			conns[th] = dialTCP(asyncAddr)
		}
		var wg sync.WaitGroup
		t0 := time.Now()
		for th := 0; th < threads; th++ {
			wg.Add(1)
			go func(tid int, c *net.TCPConn) {
				defer wg.Done()
				tx := make([]byte, pipe*24)
				var hdr [12]byte
				var body [64]byte
				for r := 0; r < rounds; r++ {
					for p := 0; p < pipe; p++ {
						k := int64(((tid*7919 + (r*pipe+p)*1009) % nRows) + 1)
						off := p * 24
						binary.BigEndian.PutUint16(tx[off:off+2], pMagic)
						tx[off+2] = pVer
						tx[off+3] = pOpGet
						binary.BigEndian.PutUint32(tx[off+4:off+8], uint32(p+1))
						binary.BigEndian.PutUint32(tx[off+8:off+12], 12)
						binary.BigEndian.PutUint32(tx[off+12:off+16], 0)
						binary.BigEndian.PutUint64(tx[off+16:off+24], uint64(k))
					}
					if _, err := c.Write(tx); err != nil {
						panic(err)
					}
					for p := 0; p < pipe; p++ {
						op, _ := readReply(c, &hdr, body[:])
						if op != pOpRow {
							panic(fmt.Sprintf("bad pipe reply: op=0x%x", op))
						}
					}
				}
			}(th, conns[th])
		}
		wg.Wait()
		dt := time.Since(t0)
		for _, c := range conns {
			_ = c.Close()
		}
		total := threads * pipe * rounds
		fmt.Printf("  16-Client PIPELINED GET (depth=64):      %10.0f ops/s (%d ops in %.2f ms)\n",
			float64(total)/dt.Seconds(), total, dt.Seconds()*1000)
	}

	// 3. 16-client Concurrent DURABLE fdatasync MUTATE on REAL NVMe disk! (3,200 ops)
	{
		const threads = 16
		const perThr = 200
		conns := make([]*net.TCPConn, threads)
		for th := 0; th < threads; th++ {
			conns[th] = dialTCP(syncAddr)
		}
		var wg sync.WaitGroup
		t0 := time.Now()
		for th := 0; th < threads; th++ {
			wg.Add(1)
			go func(tid int, c *net.TCPConn) {
				defer wg.Done()
				pkt := make([]byte, 12+39)
				var hdr [12]byte
				var body [64]byte
				for i := 0; i < perThr; i++ {
					id := int64(tid*10000 + i + 1)
					binary.BigEndian.PutUint16(pkt[0:2], pMagic)
					pkt[2] = pVer
					pkt[3] = pOpMut
					binary.BigEndian.PutUint32(pkt[4:8], uint32(i+1))
					binary.BigEndian.PutUint32(pkt[8:12], 39)
					pkt[12] = 1
					binary.BigEndian.PutUint32(pkt[13:17], 0)
					binary.BigEndian.PutUint64(pkt[17:25], uint64(id))
					binary.BigEndian.PutUint16(pkt[25:27], 2)
					binary.BigEndian.PutUint16(pkt[27:29], 1)
					pkt[29] = 0
					binary.BigEndian.PutUint64(pkt[30:38], uint64(i))
					binary.BigEndian.PutUint16(pkt[38:40], 2)
					pkt[40] = 0
					binary.BigEndian.PutUint64(pkt[41:49], uint64(i*10))
					binary.BigEndian.PutUint16(pkt[49:51], 0)
					if _, err := c.Write(pkt); err != nil {
						panic(err)
					}
					op, _ := readReply(c, &hdr, body[:])
					if op != pOpOk {
						panic(fmt.Sprintf("bad sync mut reply: op=0x%x", op))
					}
				}
			}(th, conns[th])
		}
		wg.Wait()
		dt := time.Since(t0)
		for _, c := range conns {
			_ = c.Close()
		}
		total := threads * perThr
		fmt.Printf("  16-Client REAL-NVMe Durable MUTATE:      %10.0f ops/s (%d ops in %.2f ms)\n",
			float64(total)/dt.Seconds(), total, dt.Seconds()*1000)
	}
}
