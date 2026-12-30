package doublepulse

// Adaptive control-plane policy for DualSwitch overflow lanes. It consumes
// queue pressure and downstream latency metrics and returns bounded tuning
// recommendations. It never changes packet bytes or cryptographic formulas.

import (
	"crypto/sha256"
	"errors"
	"sort"
	"sync"
)

type LanePressureSample struct {
	FillRatio   float64
	State       OverflowState
	OldestAgeUS float64
	DropDelta   uint64
}

type PipelineTuning struct {
	BatchSize            int
	IngressCreditPercent int
	TargetWorkers        int
	ShedNewest           bool
	Reason               string
}

type PipelinePressureController struct {
	mu sync.Mutex

	batches     []int
	batchIndex  int
	minWorkers  int
	maxWorkers  int
	workers     int
	deadlineUS  float64
	alpha       float64
	fillEWMA    float64
	latencyEWMA float64
}

func NewPipelinePressureController(
	supportedBatches []int,
	initialBatch int,
	minWorkers int,
	maxWorkers int,
	initialWorkers int,
	latencyDeadlineUS float64,
	ewmaAlpha float64,
) (*PipelinePressureController, error) {
	if len(supportedBatches) == 0 {
		return nil, errors.New("supported batches must not be empty")
	}
	seen := make(map[int]struct{}, len(supportedBatches))
	batches := make([]int, 0, len(supportedBatches))
	for _, value := range supportedBatches {
		if value <= 0 {
			return nil, errors.New("supported batches must be positive")
		}
		if _, ok := seen[value]; !ok {
			seen[value] = struct{}{}
			batches = append(batches, value)
		}
	}
	sort.Ints(batches)
	batchIndex := -1
	for i, value := range batches {
		if value == initialBatch {
			batchIndex = i
			break
		}
	}
	if batchIndex < 0 {
		return nil, errors.New("initial batch must be one of supported batches")
	}
	if minWorkers < 1 || minWorkers > initialWorkers || initialWorkers > maxWorkers {
		return nil, errors.New("worker bounds are invalid")
	}
	if latencyDeadlineUS <= 0 {
		return nil, errors.New("latency deadline must be positive")
	}
	if ewmaAlpha <= 0 || ewmaAlpha > 1 {
		return nil, errors.New("EWMA alpha must be in (0, 1]")
	}
	return &PipelinePressureController{
		batches:    batches,
		batchIndex: batchIndex,
		minWorkers: minWorkers,
		maxWorkers: maxWorkers,
		workers:    initialWorkers,
		deadlineUS: latencyDeadlineUS,
		alpha:      ewmaAlpha,
	}, nil
}

func NewDefaultPipelinePressureController() *PipelinePressureController {
	controller, err := NewPipelinePressureController([]int{1, 4, 16, 32}, 16, 1, 16, 4, 20, 0.25)
	if err != nil {
		panic(err)
	}
	return controller
}

func (controller *PipelinePressureController) Update(samples []LanePressureSample, downstreamLatencyUS float64) PipelineTuning {
	controller.mu.Lock()
	defer controller.mu.Unlock()

	maxFill := 0.0
	maxAge := 0.0
	var drops uint64
	hasBuffering := false
	hasThrottled := false
	hasShedding := false
	for _, sample := range samples {
		fill := clamp01(sample.FillRatio)
		if fill > maxFill {
			maxFill = fill
		}
		age := sample.OldestAgeUS
		if age < 0 {
			age = 0
		}
		if age > maxAge {
			maxAge = age
		}
		drops += sample.DropDelta
		switch sample.State {
		case OverflowBuffering:
			hasBuffering = true
		case OverflowThrottled:
			hasThrottled = true
		case OverflowShedding:
			hasShedding = true
		}
	}
	if downstreamLatencyUS < 0 {
		downstreamLatencyUS = 0
	}
	controller.fillEWMA = controller.alpha*maxFill + (1-controller.alpha)*controller.fillEWMA
	controller.latencyEWMA = controller.alpha*downstreamLatencyUS + (1-controller.alpha)*controller.latencyEWMA

	shed := hasShedding || drops > 0
	overloaded := shed || hasThrottled || controller.fillEWMA >= 0.75
	latencyPressure := maxAge >= controller.deadlineUS || controller.latencyEWMA >= controller.deadlineUS

	credit := 100
	reason := "normal"
	switch {
	case overloaded:
		if controller.workers < controller.maxWorkers {
			controller.workers++
		}
		if !latencyPressure && controller.batchIndex < len(controller.batches)-1 {
			controller.batchIndex++
		}
		if shed {
			credit = 10
			reason = "shedding"
		} else {
			credit = 35
			reason = "overflow pressure"
		}
	case controller.fillEWMA >= 0.45 || hasBuffering:
		if !latencyPressure && controller.batchIndex < len(controller.batches)-1 {
			controller.batchIndex++
		}
		credit = 70
		reason = "absorbing burst"
	default:
		if latencyPressure && controller.batchIndex > 0 {
			controller.batchIndex--
		} else if controller.fillEWMA < 0.15 && controller.workers > controller.minWorkers {
			controller.workers--
		}
	}

	return PipelineTuning{
		BatchSize:            controller.batches[controller.batchIndex],
		IngressCreditPercent: credit,
		TargetWorkers:        controller.workers,
		ShedNewest:           shed,
		Reason:               reason,
	}
}

// NUMALaneIndex deterministically routes one session to a NUMA node and lane.
// It uses only the session identifier and is not part of the wire protocol.
func NUMALaneIndex(sessionKey []byte, numaNodes, lanesPerNode int) (node int, lane int, err error) {
	if numaNodes <= 0 || lanesPerNode <= 0 {
		return 0, 0, errors.New("NUMA nodes and lanes per node must be positive")
	}
	h := sha256.New()
	_, _ = h.Write([]byte("DualSwitch-v6-lane"))
	_, _ = h.Write(sessionKey)
	digest := h.Sum(nil)
	value := uint64(digest[0]) |
		uint64(digest[1])<<8 |
		uint64(digest[2])<<16 |
		uint64(digest[3])<<24 |
		uint64(digest[4])<<32 |
		uint64(digest[5])<<40 |
		uint64(digest[6])<<48 |
		uint64(digest[7])<<56
	total := uint64(numaNodes) * uint64(lanesPerNode)
	slot := value % total
	return int(slot / uint64(lanesPerNode)), int(slot % uint64(lanesPerNode)), nil
}

func clamp01(value float64) float64 {
	if value < 0 {
		return 0
	}
	if value > 1 {
		return 1
	}
	return value
}
