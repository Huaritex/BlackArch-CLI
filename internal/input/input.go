// Package input lets CLI input waits respect cancellation.
package input

import (
	"bufio"
	"context"
	"io"
)

type result[T any] struct {
	value T
	err   error
}

// wait does not close caller-owned readers. If a reader cannot be interrupted,
// one read goroutine may remain until it returns or the CLI process exits.
func wait[T any](ctx context.Context, read func() (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	done := make(chan result[T], 1)
	go func() { value, err := read(); done <- result[T]{value, err} }()
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case r := <-done:
		return r.value, r.err
	}
}
func ReadLine(ctx context.Context, reader *bufio.Reader) (string, error) {
	return wait(ctx, func() (string, error) { return reader.ReadString('\n') })
}
func ReadAll(ctx context.Context, reader io.Reader, limit int64) ([]byte, error) {
	return wait(ctx, func() ([]byte, error) { return io.ReadAll(io.LimitReader(reader, limit)) })
}
