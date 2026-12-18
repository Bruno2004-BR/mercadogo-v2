package main

import (
	"testing"
	"time"
)

var siBase = time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)

func siEv(id int64, typ, user, ip string, off time.Duration) secEvent {
	return secEvent{ID: id, Type: typ, User: user, IP: ip, At: siBase.Add(off)}
}

func TestBruteForceThreeInTenMinutes(t *testing.T) {
	ev := []secEvent{siEv(1, "login_failed", "ana", "1.1.1.1", 0), siEv(2, "login_failed", "ana", "1.1.1.1", 4*time.Minute), siEv(3, "login_failed", "ana", "1.1.1.1", 9*time.Minute)}
	b := buildSecurityIndicators(ev, siBase)["brute_force"]
	if !b.Triggered || *b.Value != 3 || b.ActorCount == 0 || b.Window != "10m móvel" {
		t.Fatalf("3 em 10 min deve disparar: %+v", b)
	}
	// dispersos por atores e por janelas: nenhum chega a 3
	ev = []secEvent{siEv(1, "login_failed", "a", "1.1.1.1", 0), siEv(2, "login_failed", "b", "2.2.2.2", time.Minute), siEv(3, "login_failed", "c", "3.3.3.3", 2*time.Minute),
		siEv(4, "login_failed", "a", "1.1.1.1", 11*time.Minute), siEv(5, "login_failed", "a", "1.1.1.1", 22*time.Minute)}
	b = buildSecurityIndicators(ev, siBase)["brute_force"]
	if b.Triggered || *b.Value != 1 {
		t.Fatalf("dispersos não disparam: %+v", b)
	}
	// mesmo IP, contas diferentes: o ator IP atinge 3
	ev = []secEvent{siEv(1, "login_failed", "a", "9.9.9.9", 0), siEv(2, "login_failed", "b", "9.9.9.9", time.Minute), siEv(3, "login_failed", "c", "9.9.9.9", 2*time.Minute)}
	if b = buildSecurityIndicators(ev, siBase)["brute_force"]; !b.Triggered {
		t.Fatalf("3 contas no mesmo IP: %+v", b)
	}
}

func TestCouponAbuseFourInOneHour(t *testing.T) {
	mk := func(n int) []secEvent {
		var ev []secEvent
		for i := 0; i < n; i++ {
			ev = append(ev, siEv(int64(i+1), "coupon_invalid", "ana", "1.1.1.1", time.Duration(i*15)*time.Minute))
		}
		return ev
	}
	if c := buildSecurityIndicators(mk(3), siBase)["coupon_abuse"]; c.Triggered || *c.Value != 3 {
		t.Fatalf("3 não dispara: %+v", c)
	}
	if c := buildSecurityIndicators(mk(4), siBase)["coupon_abuse"]; !c.Triggered || *c.Value != 4 {
		t.Fatalf("4 dispara (4 em 45 min): %+v", c)
	}
}

func TestAccessCorrelatedOncePerEventAndPartial(t *testing.T) {
	var ev []secEvent
	for i := 0; i < 5; i++ {
		ev = append(ev, siEv(int64(i+1), "login_failed", "x", "7.7.7.7", time.Duration(i)*time.Minute))
		ev = append(ev, siEv(int64(i+6), "unauthorized_access", "x", "7.7.7.7", time.Duration(i)*time.Minute))
	}
	a := buildSecurityIndicators(ev, siBase)["unauthorized_access"]
	if *a.Value != 10 || a.Triggered || a.Status != "partial" || a.Coverage == "" {
		t.Fatalf("10 não excede a meta e a cobertura é parcial: %+v", a)
	}
	ev = append(ev, siEv(11, "login_failed", "x", "7.7.7.7", 6*time.Minute), siEv(11, "login_failed", "x", "7.7.7.7", 6*time.Minute)) // mesmo id repetido conta 1x
	if a = buildSecurityIndicators(ev, siBase)["unauthorized_access"]; *a.Value != 11 || !a.Triggered || a.SampleCount != 11 {
		t.Fatalf("11 excede, duplicata por id conta uma vez: %+v", a)
	}
}

func TestSecurityNoDataIsNullAndActorsPseudonymized(t *testing.T) {
	ind := buildSecurityIndicators(nil, siBase)
	for k, v := range ind {
		if v.Value != nil || v.Status != "no_data" || v.SampleCount != 0 || v.Triggered {
			t.Errorf("%s sem amostra deve ser null/no_data: %+v", k, v)
		}
	}
	b := buildSecurityIndicators([]secEvent{siEv(1, "login_failed", "ana-segredo", "8.8.8.8", 0)}, siBase)["brute_force"]
	for _, a := range b.TopActors {
		if a.Actor == "ana-segredo" || a.Actor == "8.8.8.8" || len(a.Actor) < 8 {
			t.Errorf("ator não pseudonimizado: %q", a.Actor)
		}
	}
	for k, v := range unavailableSecurityIndicators(siBase) {
		if v.Value != nil || v.Status != "unavailable" {
			t.Errorf("%s indisponível: %+v", k, v)
		}
	}
}

func TestSecurityIndicatorsEndpointWindowAndUnreadable(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		if _, err := db.Exec("INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES ('login_failed','ana','5.5.5.5','d','WARNING',?)",
			now.Add(-time.Duration(i)*time.Minute).Format("2006-01-02 15:04:05")); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = db.Exec("INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES ('login_failed','ana','5.5.5.5','d','WARNING','lixo')")
	resp := fetchMetrics(t, server)
	b := resp.SecurityIndicators["brute_force"]
	if !b.Triggered || b.Value == nil || *b.Value != 3 || b.Status != "available" {
		t.Fatalf("endpoint: %+v", b)
	}
}
