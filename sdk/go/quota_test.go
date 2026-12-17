package superbased

import (
	"context"
	"errors"
	"testing"
)

func TestGetQuota(t *testing.T) {
	setup(t)
	gw := newStub(t)
	gw.route("GET", "/v1/sdk/quota", func(r stubReq) (int, any, map[string]string) {
		if r.Query == "customer=cust-9" {
			return 200, map[string]any{
				"api_version": "v1", "subject": map[string]any{"level": "customer", "id": "cust-9"},
				"windows": []any{map[string]any{
					"window": "monthly", "window_value": "2026-11",
					"limits": []any{map[string]any{"unit": "usd", "cap": 10, "committed": 3.25, "remaining": 6.75}},
				}},
			}, nil
		}
		return 404, map[string]any{"error": "customer_api_disabled", "message": "off"}, nil
	})
	memInit(t, Options{Destination: DestinationOnline, OrgURL: gw.URL, APIKey: "ik_1.s"})

	q, err := GetQuota(context.Background(), QuotaSubject{Customer: "cust-9"})
	if err != nil || q.Subject.ID != "cust-9" || len(q.Windows) != 1 || q.Windows[0].Limits[0].Remaining != 6.75 {
		t.Fatalf("GetQuota = %+v, %v", q, err)
	}
	if r := gw.seen("/v1/sdk/quota"); r[0].Headers.Get("Authorization") != "Bearer ik_1.s" || r[0].Headers.Get(apiVersionHeader) != "1" {
		t.Fatalf("headers %v", r[0].Headers)
	}
	if _, err := GetQuota(context.Background(), QuotaSubject{EndUser: "alice"}); !errors.Is(err, ErrCustomerAPIDisabled) {
		t.Fatalf("switched off: %v", err)
	}
	if r := gw.seen("/v1/sdk/quota"); r[1].Query != "end_user=alice" {
		t.Fatalf("end user query = %q", r[1].Query)
	}
	for _, s := range []QuotaSubject{{}, {Customer: "a", EndUser: "b"}} {
		if _, err := GetQuota(context.Background(), s); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("subject %+v: %v", s, err)
		}
	}
}

func TestGetUsageLedger(t *testing.T) {
	setup(t)
	gw := newStub(t)
	gw.route("GET", "/v1/sdk/usage-ledger", func(r stubReq) (int, any, map[string]string) {
		if r.Query == "customer=c&limit=2" {
			return 200, map[string]any{
				"api_version": "v1", "subject": map[string]any{"level": "customer", "id": "c"},
				"entries": []any{map[string]any{"request_id": "r2", "requests": 1, "windows": []any{}}}, "next_cursor": "n1",
			}, nil
		}
		if r.Query == "customer=c&limit=2&cursor=n1" {
			return 200, map[string]any{"entries": []any{map[string]any{"request_id": "r1"}}, "next_cursor": ""}, nil
		}
		return 500, map[string]any{"error": "internal"}, nil
	})
	memInit(t, Options{Destination: DestinationOnline, OrgURL: gw.URL, APIKey: "ik_1.s"})
	p, err := GetUsageLedger(context.Background(), QuotaSubject{Customer: "c"}, "", 2)
	if err != nil || len(p.Entries) != 1 || p.Entries[0].RequestID != "r2" || p.NextCursor != "n1" {
		t.Fatalf("page 1 = %+v, %v", p, err)
	}
	p, err = GetUsageLedger(context.Background(), QuotaSubject{Customer: "c"}, p.NextCursor, 2)
	if err != nil || len(p.Entries) != 1 || p.NextCursor != "" {
		t.Fatalf("page 2 = %+v, %v", p, err)
	}
	if _, err := GetUsageLedger(context.Background(), QuotaSubject{Customer: "c"}, "", 9); !errors.Is(err, ErrQuotaUnavailable) {
		t.Fatalf("server error: %v", err)
	}
	if _, err := GetUsageLedger(context.Background(), QuotaSubject{Customer: "c"}, "", 501); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("limit 501: %v", err)
	}
}

func TestGetQuotaNeedsTheOnlineDestination(t *testing.T) {
	setup(t)
	memInit(t, Options{Destination: DestinationLocal, NodeURL: deadURL(t)})
	if _, err := GetQuota(context.Background(), QuotaSubject{Customer: "c"}); !errors.Is(err, ErrQuotaUnavailable) {
		t.Fatalf("local only: %v", err)
	}
}
