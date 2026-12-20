package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const dnsConnectionTimeout = 30 * time.Second

// ServeUDP serves DNS messages received on conn. Requests beyond the resolver's
// concurrency limit are dropped so a burst cannot create unbounded goroutines.
func (r *Resolver) ServeUDP(ctx context.Context, conn net.PacketConn) error {
	if r == nil || ctx == nil || conn == nil {
		return errors.New("DNS resolver, context, and packet connection are required")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer func() { _ = conn.Close() }()

	semaphore := make(chan struct{}, r.options.MaxConcurrent)
	var workers sync.WaitGroup
	buffer := make([]byte, defaultMaxMessage)
	for {
		count, remote, err := conn.ReadFrom(buffer)
		if err != nil {
			workers.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read DNS datagram: %w", err)
		}
		if !r.AllowsSource(remote.String()) {
			continue
		}
		select {
		case semaphore <- struct{}{}:
		default:
			continue
		}
		packet := append([]byte(nil), buffer[:count]...)
		peer := remote
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-semaphore }()
			response, _ := r.Resolve(ctx, packet)
			response = truncateUDPResponse(packet, response)
			if len(response) > 0 && ctx.Err() == nil {
				_, _ = conn.WriteTo(response, peer)
			}
		}()
	}
}

// ServeTCP serves length-prefixed DNS messages on conn. Passing a TLS listener
// provides DNS-over-TLS using the same bounded message and concurrency rules.
func (r *Resolver) ServeTCP(ctx context.Context, conn net.Listener) error {
	if r == nil || ctx == nil || conn == nil {
		return errors.New("DNS resolver, context, and listener are required")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer func() { _ = conn.Close() }()

	semaphore := make(chan struct{}, r.options.MaxConcurrent)
	var workers sync.WaitGroup
	for {
		client, err := conn.Accept()
		if err != nil {
			workers.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept DNS stream: %w", err)
		}
		if !r.AllowsSource(client.RemoteAddr().String()) {
			_ = client.Close()
			continue
		}
		select {
		case semaphore <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-semaphore }()
				r.serveTCPConnection(ctx, client)
			}()
		default:
			_ = client.Close()
		}
	}
}

func (r *Resolver) serveTCPConnection(ctx context.Context, conn net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer func() { _ = conn.Close() }()
	for {
		if err := conn.SetDeadline(time.Now().Add(dnsConnectionTimeout)); err != nil {
			return
		}
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		packetLength := int(binary.BigEndian.Uint16(length[:]))
		if packetLength == 0 {
			return
		}
		if packetLength > r.options.MaxMessageBytes {
			return
		}
		packet := make([]byte, packetLength)
		if _, err := io.ReadFull(conn, packet); err != nil {
			return
		}
		response, _ := r.Resolve(ctx, packet)
		if len(response) == 0 || len(response) > defaultMaxMessage {
			return
		}
		binary.BigEndian.PutUint16(length[:], uint16(len(response)))
		if _, err := conn.Write(length[:]); err != nil {
			return
		}
		if _, err := conn.Write(response); err != nil {
			return
		}
	}
}
