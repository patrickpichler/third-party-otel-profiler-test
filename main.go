package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/times"
	"go.opentelemetry.io/ebpf-profiler/tracehandler"
	profiler "go.opentelemetry.io/ebpf-profiler/tracer"
	profilertracertypes "go.opentelemetry.io/ebpf-profiler/tracer/types"
	"patrickpichler.dev/third-party-otel-profiler-test/pkg/tracer"
)

func main() {
	log := slog.Default()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()

	rep := &SimpleTraceReporter{
		func(correlationID uint64) (netip.AddrPort, error) {
			return netip.AddrPort{}, nil
		},
	}

	if err := startProfiler(ctx, rep); err != nil {
		log.Error("error starting profiler", slog.Any("error", err.Error()))
		os.Exit(1)
	}

	fmt.Println("polling profiler links...")
	prog, m, err := pollFindProfilerLinks(ctx, 5*time.Second)
	if err != nil {
		log.Error("error finding profiler links", slog.Any("error", err.Error()))
		os.Exit(1)
	}

	fmt.Println("loading tracer...")
	t, err := tracer.New(log, tracer.TracerCfg{
		TailCallTarget: prog,
		GenericParams:  m,
	})
	if err != nil {
		log.Error("error creating tracer", slog.Any("error", err.Error()))
		os.Exit(1)
	}
	fmt.Println("tracer loaded...")

	if err := t.Init(); err != nil {
		log.Error("error initializing the tracer", slog.Any("error", err.Error()))
		os.Exit(1)
	}

	rep.connectionResolver = func(correlationID uint64) (netip.AddrPort, error) {
		return t.GetAddrPort(correlationID)
	}

	if err := t.Attach(); err != nil {
		log.Error("error attaching tracer", slog.Any("error", err.Error()))
		os.Exit(1)
	}

	fmt.Println("running...")
	<-ctx.Done()
}

func startProfiler(ctx context.Context, rep reporter.Reporter) error {
	if err := profiler.ProbeBPFSyscall(); err != nil {
		return fmt.Errorf("failed to probe eBPF syscall: %w", err)
	}

	intervals := times.New(5*time.Second, 5*time.Second, 1*time.Minute)

	trc, err := profiler.NewTracer(ctx, &profiler.Config{
		Intervals:      intervals,
		IncludeTracers: profilertracertypes.AllTracers(),
		// TODO(patrick.pichler): this is a random guess
		SamplesPerSecond:       100,
		MapScaleFactor:         0,
		FilterErrorFrames:      false,
		KernelVersionCheck:     true,
		VerboseMode:            true,
		BPFVerifierLogLevel:    0,
		ProbabilisticInterval:  0,
		ProbabilisticThreshold: 0,
		OffCPUThreshold:        0,
		LoadProbe:              true,
	})
	if err != nil {
		return fmt.Errorf("error loading profiler: %w", err)
	}
	trc.StartPIDEventProcessor(ctx)
	if err := trc.AttachSchedMonitor(); err != nil {
		return fmt.Errorf("failed to attach scheduler monitor: %w", err)
	}

	// Spawn monitors for the various result maps
	traceCh := make(chan *host.Trace)

	if err := trc.StartMapMonitors(ctx, traceCh); err != nil {
		return fmt.Errorf("failed to start map monitors: %v", err)
	}

	// TODO(patrick.pichler): random guess
	cacheSize := 100

	if err := rep.Start(ctx); err != nil {
		return fmt.Errorf("error starting reporter: %w", err)
	}

	if _, err := tracehandler.Start(ctx, rep, trc.TraceProcessor(), traceCh, intervals, uint32(cacheSize)); err != nil {
		return fmt.Errorf("error starting tracehandler: %w", err)
	}

	return nil
}

type SimpleTraceReporter struct {
	connectionResolver func(correlationID uint64) (netip.AddrPort, error)
}

func (s *SimpleTraceReporter) ReportTraceEvent(trace *libpf.Trace, meta *samples.TraceEventMeta) error {
	addr, err := s.connectionResolver(meta.CorrelationID)
	if err != nil {
		fmt.Println("==> error resolving connection data for trace", meta.Comm, meta.PID, meta.TID, meta.CorrelationID)
		return nil
	}

	fmt.Println("==> got trace", meta.Comm, meta.PID, meta.TID, meta.CorrelationID, "connecting to", addr.String())
	for _, h := range trace.Frames {
		fmt.Println(h.Value().FunctionName)
	}
	return nil
}

func (s *SimpleTraceReporter) Start(context.Context) error {
	return nil
}

func (s *SimpleTraceReporter) Stop() {
}

var _ reporter.Reporter = (*SimpleTraceReporter)(nil)

func pollFindProfilerLinks(ctx context.Context, timeout time.Duration) (*ebpf.Program, *ebpf.Map, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	t := time.NewTicker(1 * time.Second)
	defer t.Stop()

	for {
		select {
		case <-t.C:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}

		prog, m, err := findProfilerLinks(ctx)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}

			return nil, nil, err
		}

		return prog, m, nil
	}
}

func findProfilerLinks(ctx context.Context) (*ebpf.Program, *ebpf.Map, error) {
	prog, err := findProgram(ctx, "uprobe__generic", ebpf.Kprobe)
	if err != nil {
		return nil, nil, err
	}

	m, err := findMap(ctx, "generic_params", ebpf.PerCPUArray)
	if err != nil {
		return nil, nil, err
	}

	return prog, m, nil
}

func findProgram(ctx context.Context, name string, t ebpf.ProgramType) (*ebpf.Program, error) {
	id := ebpf.ProgramID(0)

	for {
		select {
		case <-ctx.Done():
			return nil, context.Canceled
		default:
		}

		nextID, err := ebpf.ProgramGetNextID(id)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return nil, err
		}

		prog, err := ebpf.NewProgramFromID(nextID)
		if err != nil {
			// The program can disappear between getting the ID and loading it.
			if errors.Is(err, os.ErrNotExist) {
				break
			}

			return nil, fmt.Errorf("error getting program from ID: %w", err)
		}
		progInfo, err := prog.Info()
		if err != nil {
			prog.Close()
			return nil, fmt.Errorf("error while retrieving program info (id: %d): %w", nextID, err)
		}

		if progInfo.Type == t && progInfo.Name == name {
			return prog, nil
		}

		prog.Close()
		id = nextID
	}

	return nil, fmt.Errorf("error getting progam name: %q, type: %d: %w", name, t, os.ErrNotExist)
}

func findMap(ctx context.Context, name string, t ebpf.MapType) (*ebpf.Map, error) {
	id := ebpf.MapID(0)

	for {
		select {
		case <-ctx.Done():
			return nil, context.Canceled
		default:
		}

		nextID, err := ebpf.MapGetNextID(id)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return nil, err
		}

		m, err := ebpf.NewMapFromID(nextID)
		if err != nil {
			// The program can disappear between getting the ID and loading it.
			if errors.Is(err, os.ErrNotExist) {
				break
			}

			return nil, fmt.Errorf("error getting map from ID: %w", err)
		}
		mapInfo, err := m.Info()
		if err != nil {
			m.Close()
			return nil, fmt.Errorf("error while retrieving program info (id: %d): %w", nextID, err)
		}

		if mapInfo.Type == t && mapInfo.Name == name {
			return m, nil
		}

		m.Close()
		id = nextID
	}
	return nil, os.ErrNotExist
}
