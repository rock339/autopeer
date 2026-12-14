package protocol_test

import (
	"strings"
	"testing"
	"time"

	"dn42-autopeer/internal/protocol"
)

func validWork() protocol.Work {
	return protocol.Work{
		Version:           protocol.Version,
		NodeID:            "sin1",
		Revision:          3,
		DeadlineUnixMilli: time.Now().Add(time.Minute).UnixMilli(),
		Files: []protocol.File{
			{Path: "/etc/wireguard/dn42abc.conf", Content: []byte("[Interface]\n")},
		},
	}
}

func TestWorkValidate(t *testing.T) {
	if err := validWork().Validate(); err != nil {
		t.Fatalf("valid work rejected: %v", err)
	}

	cases := map[string]func(*protocol.Work){
		"version":  func(w *protocol.Work) { w.Version = 99 },
		"node":     func(w *protocol.Work) { w.NodeID = " " },
		"revision": func(w *protocol.Work) { w.Revision = 0 },
		"deadline": func(w *protocol.Work) { w.DeadlineUnixMilli = 0 },
		"no files": func(w *protocol.Work) { w.Files = nil },
		"relative path": func(w *protocol.Work) {
			w.Files = []protocol.File{{Path: "relative.conf", Content: []byte("x")}}
		},
		"empty content": func(w *protocol.Work) {
			w.Files = []protocol.File{{Path: "/a", Content: nil}}
		},
		"duplicate path": func(w *protocol.Work) {
			w.Files = append(w.Files, w.Files[0])
		},
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			work := validWork()
			mutate(&work)
			if err := work.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}

func TestWorkValidateSizeLimits(t *testing.T) {
	work := validWork()
	work.Files = []protocol.File{{Path: "/big", Content: make([]byte, protocol.MaxFileSize+1)}}
	if err := work.Validate(); err == nil {
		t.Fatal("expected size error")
	}
}

func TestReportValidate(t *testing.T) {
	valid := protocol.Report{
		Version:  protocol.Version,
		NodeID:   "sin1",
		WorkID:   "sin1-1",
		Revision: 1,
		Phase:    "done",
		OK:       true,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid report rejected: %v", err)
	}

	invalid := valid
	invalid.WorkID = ""
	if err := invalid.Validate(); err == nil || !strings.Contains(err.Error(), "work_id") {
		t.Fatalf("expected work_id error, got %v", err)
	}
}

func TestDeadline(t *testing.T) {
	moment := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)
	work := protocol.Work{DeadlineUnixMilli: moment.UnixMilli()}
	if !work.Deadline().Equal(moment) {
		t.Fatalf("deadline = %s, want %s", work.Deadline(), moment)
	}
}
