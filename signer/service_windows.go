package main

import (
	"context"
	"golang.org/x/sys/windows/svc"
	"log"
	"time"
)

type handler struct{ c Config }

func (h handler) Execute(_ []string, in <-chan svc.ChangeRequest, out chan<- svc.Status) (bool, uint32) {
	out <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			if err := h.c.poll(ctx, false); err != nil {
				log.Print(err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(h.c.Interval) * time.Second):
			}
		}
	}()
	out <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for req := range in {
		switch req.Cmd {
		case svc.Interrogate:
			out <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			out <- svc.Status{State: svc.StopPending}
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
			}
			return false, 0
		}
	}
	return false, 0
}
func service(c Config) bool {
	ok, e := svc.IsWindowsService()
	if e != nil {
		log.Fatal(e)
	}
	if !ok {
		return false
	}
	if err := svc.Run("PatchplanSigner", handler{c}); err != nil {
		log.Fatal(err)
	}
	return true
}
