// Runner for the OFFICIAL standardwebhooks Go reference library.
//
// The library reads time.Now() with no injection point, so this runs inside
// testing/synctest's virtual clock (Go 1.25+), sleeping the bubble forward to
// the corpus's fixed reference time. Same intent as the Python and Node
// runners' clock patches: no verdict may depend on the wall clock.
//
// Emits the runner protocol to runner_out.jsonl; run.sh runs this test and
// cats the file, so verify.py --compare sees only JSON lines.
//
// Same three-way verdict mapping as the other runners: the library's error
// return is a clean FAIL, while a panic is caught and recorded as
// error:panic, because rejecting malformed input and crashing on it are
// different findings.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"testing/synctest"
	"time"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

type keyEntry struct {
	Whsec string `json:"whsec"`
	Whpk  string `json:"whpk"`
}

type producedBy struct {
	Scheme     string  `json:"scheme"`
	KeyRef     string  `json:"key_ref"`
	MsgID      *string `json:"msg_id"`
	Timestamp  *string `json:"timestamp"`
	Payload    *string `json:"payload"`
	EndpointID string  `json:"endpoint_id"`
}

type signatureEntry struct {
	Value      string      `json:"value"`
	ProducedBy *producedBy `json:"produced_by"`
}

type consumer struct {
	Scheme           string   `json:"scheme"`
	ToleranceSeconds int      `json:"tolerance_seconds"`
	SecretRef        string   `json:"secret_ref"`
	PublicKeyRefs    []string `json:"public_key_refs"`
	EndpointID       string   `json:"endpoint_id"`
}

type vector struct {
	ID               string            `json:"id"`
	Payload          string            `json:"payload"`
	PayloadEncoding  string            `json:"payload_encoding"`
	Headers          map[string]string `json:"headers"`
	Now              int64             `json:"now"`
	Consumer         consumer          `json:"consumer"`
	SignatureEntries []signatureEntry  `json:"signature_entries"`
}

type corpus struct {
	Keys    map[string]keyEntry `json:"keys"`
	Vectors []vector            `json:"vectors"`
}

type resultLine struct {
	ID         string            `json:"id"`
	Verdict    string            `json:"verdict"`
	Class      string            `json:"class"`
	Recomputed map[string]string `json:"recomputed"`
}

func decodePayload(v vector) ([]byte, error) {
	if v.PayloadEncoding == "base64" {
		return base64.StdEncoding.DecodeString(v.Payload)
	}
	return []byte(v.Payload), nil
}

func buildHeaders(v vector) http.Header {
	h := http.Header{}
	for name, value := range v.Headers {
		h.Set(name, value)
	}
	return h
}

func verifyOne(c corpus, v vector) (verdict, class string) {
	defer func() {
		if r := recover(); r != nil {
			verdict, class = "FAIL", fmt.Sprintf("error:panic:%v", r)
		}
	}()
	payload, err := decodePayload(v)
	if err != nil {
		return "FAIL", "error:payload_decode"
	}
	headers := buildHeaders(v)
	if v.Consumer.Scheme == "symmetric" {
		wh, err := standardwebhooks.NewWebhook(c.Keys[v.Consumer.SecretRef].Whsec)
		if err != nil {
			return "FAIL", fmt.Sprintf("error:constructor:%v", err)
		}
		if err := wh.Verify(payload, headers); err != nil {
			return "FAIL", "signature_mismatch"
		}
		return "PASS", "ok"
	}
	keys := make([]string, 0, len(v.Consumer.PublicKeyRefs))
	for _, ref := range v.Consumer.PublicKeyRefs {
		keys = append(keys, c.Keys[ref].Whpk)
	}
	wh, err := standardwebhooks.NewWebhookAsymmetric(v.Consumer.EndpointID, keys)
	if err != nil {
		return "FAIL", fmt.Sprintf("error:constructor:%v", err)
	}
	if err := wh.Verify(payload, headers); err != nil {
		return "FAIL", "signature_mismatch"
	}
	return "PASS", "ok"
}

func recompute(c corpus, v vector) map[string]string {
	// Producer-side check for symmetric produced_by entries, using the
	// official library's own Sign(). Asymmetric entries would need the
	// private seed through WebhookAsymmetricSigner; the corpus publishes
	// seeds, but constructing the library's expected secret-key format is
	// its own question, so they are omitted and the harness skips them.
	out := map[string]string{}
	headerMsgID := v.Headers["webhook-id"]
	if headerMsgID == "" {
		headerMsgID = v.Headers["Webhook-Id"]
	}
	headerTS := v.Headers["webhook-timestamp"]
	if headerTS == "" {
		headerTS = v.Headers["Webhook-Timestamp"]
	}
	for index, entry := range v.SignatureEntries {
		p := entry.ProducedBy
		if p == nil || p.Scheme != "symmetric" {
			continue
		}
		wh, err := standardwebhooks.NewWebhook(c.Keys[p.KeyRef].Whsec)
		if err != nil {
			out[fmt.Sprint(index)] = fmt.Sprintf("SIGN_ERROR:%v", err)
			continue
		}
		msgID := headerMsgID
		if p.MsgID != nil {
			msgID = *p.MsgID
		}
		tsStr := headerTS
		if p.Timestamp != nil {
			tsStr = *p.Timestamp
		}
		var ts int64
		fmt.Sscanf(tsStr, "%d", &ts)
		payload, _ := decodePayload(v)
		if p.Payload != nil {
			payload = []byte(*p.Payload)
		}
		signed, err := wh.Sign(msgID, time.Unix(ts, 0), payload)
		if err != nil {
			out[fmt.Sprint(index)] = fmt.Sprintf("SIGN_ERROR:%v", err)
			continue
		}
		out[fmt.Sprint(index)] = signed
	}
	return out
}

func TestRunner(t *testing.T) {
	raw, err := os.ReadFile("../../../vectors.json")
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var c corpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("parse corpus: %v", err)
	}
	out, err := os.Create("runner_out.jsonl")
	if err != nil {
		t.Fatalf("create output: %v", err)
	}
	defer out.Close()
	enc := json.NewEncoder(out)

	synctest.Test(t, func(t *testing.T) {
		// The bubble's clock starts at 2000-01-01; sleep forward to the
		// corpus reference time so tolerance checks see the intended now.
		target := time.Unix(c.Vectors[0].Now, 0)
		time.Sleep(target.Sub(time.Now()))
		for _, v := range c.Vectors {
			verdict, class := verifyOne(c, v)
			if err := enc.Encode(resultLine{
				ID:         v.ID,
				Verdict:    verdict,
				Class:      class,
				Recomputed: recompute(c, v),
			}); err != nil {
				t.Fatalf("encode: %v", err)
			}
		}
	})
}
