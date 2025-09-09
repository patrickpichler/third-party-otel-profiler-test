package tracer

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

type TracerCfg struct {
	TailCallTarget *ebpf.Program
	GenericParams  *ebpf.Map
}

type Tracer struct {
	log    *slog.Logger
	objs   *tracerObjects
	loaded atomic.Bool
	cfg    TracerCfg

	securitySocketConnectLink link.Link
}

func New(log *slog.Logger, cfg TracerCfg) (Tracer, error) {
	return Tracer{
		log: log,
		cfg: cfg,
	}, nil
}

func (t *Tracer) load() error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("error while removing memlock: %w", err)
	}

	spec, err := loadTracer()
	if err != nil {
		return fmt.Errorf("error while loading bpf spec: %w", err)
	}

	objs := tracerObjects{}
	if err := spec.LoadAndAssign(&objs, &ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{
			"generic_params": t.cfg.GenericParams,
		},
	}); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.log.Error(fmt.Sprintf("Verifier error: %+v", ve))
		}

		return fmt.Errorf("error while loading and assigning tracer objs: %w", err)
	}

	t.objs = &objs

	if err := t.objs.tracerMaps.TailCallMap.Update(int32(0), t.cfg.TailCallTarget, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("error updating tail_call_map: %w", err)
	}

	t.loaded.Store(true)

	return nil
}

func (t *Tracer) Attach() error {
	if !t.loaded.Load() {
		return errors.New("tracer needs to be loaded before it can be attached")
	}

	kprobeLink, err := link.Kprobe("security_socket_connect", t.objs.tracerPrograms.SecuritySocketConnect, &link.KprobeOptions{})
	if err != nil {
		return fmt.Errorf("error attaching kprobe: %w", err)
	}

	t.securitySocketConnectLink = kprobeLink

	return nil
}

func (t *Tracer) Init() error {
	if err := t.load(); err != nil {
		return fmt.Errorf("error loading tracer: %w", err)
	}

	return nil
}

func (t *Tracer) GetAddrPort(correlationID uint64) (netip.AddrPort, error) {
	var c tracerCorrelationContext

	if err := t.objs.tracerMaps.ContextMap.Lookup(correlationID, &c); err != nil {
		return netip.AddrPort{}, fmt.Errorf("error resolving context for id %d: %w", correlationID, err)
	}

	v := c.Addr

	addr := netip.AddrFrom4([4]byte{
		byte(v >> 24),
		byte(v >> 16),
		byte(v >> 8),
		byte(v),
	})

	return netip.AddrPortFrom(addr, c.Port), nil
}
