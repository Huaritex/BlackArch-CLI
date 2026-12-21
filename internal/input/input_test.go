package input

import (
	"bufio"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestCancellationDuringRead(t *testing.T) {
	for _, line := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		reader, writer := io.Pipe()
		done := make(chan error, 1)
		go func() {
			var err error
			if line {
				_, err = ReadLine(ctx, bufio.NewReader(reader))
			} else {
				_, err = ReadAll(ctx, reader, 1024)
			}
			done <- err
		}()
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("input ignored cancellation")
		}
		_ = writer.Close()
		_ = reader.Close()
	}
}
