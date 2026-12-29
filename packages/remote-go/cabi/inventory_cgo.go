// SPDX-License-Identifier: GPL-3.0-or-later

//go:build cgo && ownmesh_huks

package main

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"

import (
	"encoding/json"
	"time"
	"unsafe"

	"ownmesh/remote-go/pkg/remote"
)

const (
	inventoryMaxRawBytes   = 1 << 20
	inventoryMaxStateBytes = 256 << 10
	inventoryMaxNowMS      = 253402300799999
	inventoryTimestampFmt  = "2006-01-02T15:04:05Z"
)

type inventoryABIResponse struct {
	OK      bool   `json:"ok"`
	Code    string `json:"code"`
	Payload string `json:"payload,omitempty"`
}

type inventoryABIGrant struct {
	Remote    string `json:"remote"`
	Files     string `json:"files"`
	Clipboard bool   `json:"clipboard"`
}

type inventoryABITarget struct {
	TargetID           string            `json:"target_id"`
	Name               string            `json:"name"`
	Addresses          []string          `json:"addresses"`
	Transport          string            `json:"transport"`
	SSHHostFingerprint string            `json:"ssh_host_fingerprint"`
	Grant              inventoryABIGrant `json:"grant"`
}

type inventoryABIPayload struct {
	State     *remote.TrustState   `json:"state"`
	Targets   []inventoryABITarget `json:"targets"`
	Revision  uint64               `json:"revision"`
	Sequence  uint64               `json:"sequence"`
	ExpiresAt string               `json:"expires_at"`
}

func sanitizeInventoryCode(code string) string {
	if len(code) == 0 || len(code) > 64 {
		return "inventory_invalid"
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return "inventory_invalid"
		}
	}
	return code
}

func encodeInventoryError(code string) string {
	b, err := json.Marshal(inventoryABIResponse{
		OK:   false,
		Code: sanitizeInventoryCode(code),
	})
	if err != nil {
		return `{"ok":false,"code":"internal_error"}`
	}
	return string(b)
}

func encodeInventoryOK(payload []byte) string {
	b, err := json.Marshal(inventoryABIResponse{
		OK:      true,
		Code:    "ok",
		Payload: string(payload),
	})
	if err != nil {
		return `{"ok":false,"code":"internal_error"}`
	}
	return string(b)
}

func extractVerifiedExpiresAt(raw []byte, now time.Time) (string, bool) {
	var env struct {
		Payload struct {
			Expires string `json:"expires"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", false
	}
	s := env.Payload.Expires
	if len(s) != 20 || s[19] != 'Z' {
		return "", false
	}
	t, err := time.Parse(inventoryTimestampFmt, s)
	if err != nil || t.Format(inventoryTimestampFmt) != s || !t.UTC().After(now) {
		return "", false
	}
	return s, true
}

func verifyInventoryJSON(raw, stateRaw []byte, nowMS int64) string {
	if len(raw) == 0 || len(raw) > inventoryMaxRawBytes ||
		len(stateRaw) == 0 || len(stateRaw) > inventoryMaxStateBytes ||
		nowMS <= 0 || nowMS > inventoryMaxNowMS {
		return encodeInventoryError("invalid_input")
	}
	st, err := remote.UnmarshalTrustState(stateRaw)
	if err != nil || st == nil {
		if code := remote.CodeOf(err); code != "" {
			return encodeInventoryError(code)
		}
		return encodeInventoryError("invalid_payload")
	}
	// This ABI takes no separate subject_device_id parameter, so the persisted
	// trust state must carry a verified subject binding.
	if st.SubjectDeviceID == "" {
		return encodeInventoryError("subject_mismatch")
	}
	now := time.UnixMilli(nowMS).UTC()
	res, err := remote.VerifyInventory(raw, st, remote.InventoryOptions{
		Now:             now,
		SubjectDeviceID: st.SubjectDeviceID,
	})
	if err != nil || res == nil || res.State == nil {
		if code := remote.CodeOf(err); code != "" {
			return encodeInventoryError(code)
		}
		return encodeInventoryError("inventory_invalid")
	}
	if res.SubjectDeviceID != st.SubjectDeviceID || res.State.SubjectDeviceID != st.SubjectDeviceID {
		return encodeInventoryError("subject_mismatch")
	}
	expiresAt, ok := extractVerifiedExpiresAt(raw, now)
	if !ok {
		return encodeInventoryError("invalid_payload")
	}
	targets := make([]inventoryABITarget, 0, len(res.Targets))
	for _, t := range res.Targets {
		addrs := make([]string, len(t.Addresses))
		copy(addrs, t.Addresses)
		targets = append(targets, inventoryABITarget{
			TargetID:           t.TargetID,
			Name:               t.Name,
			Addresses:          addrs,
			Transport:          t.Transport,
			SSHHostFingerprint: t.SSHHostFingerprint,
			Grant: inventoryABIGrant{
				Remote:    t.Grant.Remote,
				Files:     t.Grant.Files,
				Clipboard: t.Grant.Clipboard,
			},
		})
	}
	payload, err := json.Marshal(inventoryABIPayload{
		State:     res.State,
		Targets:   targets,
		Revision:  res.Revision,
		Sequence:  res.Sequence,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		return encodeInventoryError("internal_error")
	}
	return encodeInventoryOK(payload)
}

// HarmonyOS-only signed inventory verification entry point. No transport engine
// or session is created and no caller buffer is retained.
//
//export mesh_verify_inventory
func mesh_verify_inventory(raw *C.uint8_t, size C.size_t, state *C.uint8_t, stateSize C.size_t, nowMS C.int64_t) (out *C.char) {
	defer func() {
		if recover() != nil {
			out = C.CString(encodeInventoryError("internal_error"))
		}
	}()
	if raw == nil || size == 0 || size > inventoryMaxRawBytes ||
		state == nil || stateSize == 0 || stateSize > inventoryMaxStateBytes ||
		nowMS <= 0 || nowMS > inventoryMaxNowMS {
		return C.CString(encodeInventoryError("invalid_input"))
	}
	data := C.GoBytes(unsafe.Pointer(raw), C.int(size))
	defer clear(data)
	stateData := C.GoBytes(unsafe.Pointer(state), C.int(stateSize))
	defer clear(stateData)
	return C.CString(verifyInventoryJSON(data, stateData, int64(nowMS)))
}
