// SPDX-License-Identifier: GPL-3.0-or-later

//go:build openharmony && ownmesh_huks && cgo

package main

/*
#cgo LDFLAGS: -lhuks_ndk.z

#include <stddef.h>
#include <stdint.h>
#include <huks/native_huks_api.h>
#include <huks/native_huks_param.h>
#include <huks/native_huks_type.h>

static const char OWNMESH_SSH_KEY_ALIAS[] = "ownmesh.pairing.ssh.p256.v1";
static const size_t OWNMESH_HUKS_CHUNK_SIZE = 32768;

static int32_t ownmesh_huks_build_param_set(
	struct OH_Huks_ParamSet **out,
	const struct OH_Huks_Param *params,
	uint32_t count) {
	struct OH_Huks_ParamSet *ps = NULL;
	struct OH_Huks_Result res = OH_Huks_InitParamSet(&ps);
	if (res.errorCode != OH_HUKS_SUCCESS) {
		return res.errorCode;
	}
	res = OH_Huks_AddParams(ps, params, count);
	if (res.errorCode != OH_HUKS_SUCCESS) {
		OH_Huks_FreeParamSet(&ps);
		return res.errorCode;
	}
	res = OH_Huks_BuildParamSet(&ps);
	if (res.errorCode != OH_HUKS_SUCCESS) {
		OH_Huks_FreeParamSet(&ps);
		return res.errorCode;
	}
	*out = ps;
	return OH_HUKS_SUCCESS;
}

static int32_t ownmesh_huks_storage_params(struct OH_Huks_ParamSet **out) {
	const struct OH_Huks_Param params[] = {
		{
			.tag = (uint32_t)OH_HUKS_TAG_AUTH_STORAGE_LEVEL,
			.uint32Param = (uint32_t)OH_HUKS_AUTH_STORAGE_LEVEL_CE,
		},
	};
	return ownmesh_huks_build_param_set(out, params, 1);
}

static int32_t ownmesh_huks_sign_init_params(struct OH_Huks_ParamSet **out) {
	const struct OH_Huks_Param params[] = {
		{
			.tag = (uint32_t)OH_HUKS_TAG_ALGORITHM,
			.uint32Param = (uint32_t)OH_HUKS_ALG_ECC,
		},
		{
			.tag = (uint32_t)OH_HUKS_TAG_KEY_SIZE,
			.uint32Param = (uint32_t)OH_HUKS_ECC_KEY_SIZE_256,
		},
		{
			.tag = (uint32_t)OH_HUKS_TAG_PURPOSE,
			.uint32Param = (uint32_t)OH_HUKS_KEY_PURPOSE_SIGN,
		},
		{
			.tag = (uint32_t)OH_HUKS_TAG_DIGEST,
			.uint32Param = (uint32_t)OH_HUKS_DIGEST_SHA256,
		},
		{
			.tag = (uint32_t)OH_HUKS_TAG_PADDING,
			.uint32Param = (uint32_t)OH_HUKS_PADDING_NONE,
		},
		{
			.tag = (uint32_t)OH_HUKS_TAG_AUTH_STORAGE_LEVEL,
			.uint32Param = (uint32_t)OH_HUKS_AUTH_STORAGE_LEVEL_CE,
		},
	};
	return ownmesh_huks_build_param_set(out, params, 6);
}

static struct OH_Huks_Blob ownmesh_huks_ssh_alias(void) {
	struct OH_Huks_Blob alias = {
		.size = (uint32_t)(sizeof(OWNMESH_SSH_KEY_ALIAS) - 1),
		.data = (uint8_t *)OWNMESH_SSH_KEY_ALIAS,
	};
	return alias;
}

static int32_t ownmesh_huks_export_ssh_pubkey(
	uint8_t *out_buf,
	uint32_t out_cap,
	uint32_t *out_len) {
	if (out_buf == NULL || out_len == NULL || out_cap == 0) {
		return OH_HUKS_ERR_CODE_ILLEGAL_ARGUMENT;
	}
	*out_len = 0;

	struct OH_Huks_ParamSet *storage_ps = NULL;
	int32_t rc = ownmesh_huks_storage_params(&storage_ps);
	if (rc != OH_HUKS_SUCCESS) {
		return rc;
	}

	struct OH_Huks_Blob alias = ownmesh_huks_ssh_alias();
	struct OH_Huks_Result res = OH_Huks_IsKeyItemExist(&alias, storage_ps);
	if (res.errorCode != OH_HUKS_SUCCESS) {
		OH_Huks_FreeParamSet(&storage_ps);
		return res.errorCode;
	}

	struct OH_Huks_Blob pub = {
		.size = out_cap,
		.data = out_buf,
	};
	res = OH_Huks_ExportPublicKeyItem(&alias, storage_ps, &pub);
	OH_Huks_FreeParamSet(&storage_ps);
	if (res.errorCode != OH_HUKS_SUCCESS) {
		return res.errorCode;
	}
	if (pub.size == 0 || pub.size > out_cap) {
		return OH_HUKS_ERR_CODE_INTERNAL_ERROR;
	}
	*out_len = pub.size;
	return OH_HUKS_SUCCESS;
}

static int32_t ownmesh_huks_sign_ssh_message(
	const uint8_t *msg,
	size_t msg_len,
	uint8_t *out_sig,
	uint32_t out_cap,
	uint32_t *out_len) {
	if (msg == NULL || msg_len == 0 || out_sig == NULL || out_len == NULL || out_cap < OH_HUKS_SIGNATURE_MIN_SIZE) {
		return OH_HUKS_ERR_CODE_ILLEGAL_ARGUMENT;
	}
	*out_len = 0;

	struct OH_Huks_ParamSet *storage_ps = NULL;
	int32_t rc = ownmesh_huks_storage_params(&storage_ps);
	if (rc != OH_HUKS_SUCCESS) {
		return rc;
	}

	struct OH_Huks_ParamSet *init_ps = NULL;
	rc = ownmesh_huks_sign_init_params(&init_ps);
	if (rc != OH_HUKS_SUCCESS) {
		OH_Huks_FreeParamSet(&storage_ps);
		return rc;
	}

	struct OH_Huks_Blob alias = ownmesh_huks_ssh_alias();
	struct OH_Huks_Result res = OH_Huks_IsKeyItemExist(&alias, storage_ps);
	if (res.errorCode != OH_HUKS_SUCCESS) {
		OH_Huks_FreeParamSet(&init_ps);
		OH_Huks_FreeParamSet(&storage_ps);
		return res.errorCode;
	}

	uint8_t handle_buf[sizeof(uint64_t)] = {0};
	struct OH_Huks_Blob handle = {
		.size = (uint32_t)sizeof(handle_buf),
		.data = handle_buf,
	};
	res = OH_Huks_InitSession(&alias, init_ps, &handle, NULL);
	OH_Huks_FreeParamSet(&init_ps);
	if (res.errorCode != OH_HUKS_SUCCESS) {
		OH_Huks_FreeParamSet(&storage_ps);
		return res.errorCode;
	}

	size_t offset = 0;
	uint8_t update_out_buf[64] = {0};
	while (offset < msg_len) {
		size_t chunk = msg_len - offset;
		if (chunk > OWNMESH_HUKS_CHUNK_SIZE) {
			chunk = OWNMESH_HUKS_CHUNK_SIZE;
		}
		struct OH_Huks_Blob in_chunk = {
			.size = (uint32_t)chunk,
			.data = (uint8_t *)(msg + offset),
		};
		struct OH_Huks_Blob out_chunk = {
			.size = (uint32_t)sizeof(update_out_buf),
			.data = update_out_buf,
		};
		res = OH_Huks_UpdateSession(&handle, storage_ps, &in_chunk, &out_chunk);
		if (res.errorCode != OH_HUKS_SUCCESS) {
			(void)OH_Huks_AbortSession(&handle, storage_ps);
			OH_Huks_FreeParamSet(&storage_ps);
			return res.errorCode;
		}
		offset += chunk;
	}

	uint8_t empty_byte = 0;
	struct OH_Huks_Blob final_in = {
		.size = 0,
		.data = &empty_byte,
	};
	struct OH_Huks_Blob sig_out = {
		.size = out_cap,
		.data = out_sig,
	};
	res = OH_Huks_FinishSession(&handle, storage_ps, &final_in, &sig_out);
	if (res.errorCode != OH_HUKS_SUCCESS) {
		(void)OH_Huks_AbortSession(&handle, storage_ps);
		OH_Huks_FreeParamSet(&storage_ps);
		return res.errorCode;
	}
	OH_Huks_FreeParamSet(&storage_ps);

	if (sig_out.size < OH_HUKS_SIGNATURE_MIN_SIZE || sig_out.size > out_cap) {
		return OH_HUKS_ERR_CODE_INTERNAL_ERROR;
	}
	*out_len = sig_out.size;
	return OH_HUKS_SUCCESS;
}
*/
import "C"

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"unsafe"

	"ownmesh/remote-go/pkg/remote"
)

const (
	harmonySSHECDSAP256    = "ecdsa-sha2-nistp256"
	harmonyHUKSMaxSignSize = 1 << 20
	harmonyHUKSPubBufSize  = 512
	harmonyHUKSSigBufSize  = 256
)

// Fixed X.509 SPKI DER prefix for P-256 uncompressed public keys (matches
// apps/harmony/entry/src/main/ets/core/pairing.ts P256_SPKI_PREFIX).
var p256SPKIPrefix = []byte{
	0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
	0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
	0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
	0x42, 0x00, 0x04,
}

type harmonyHUKSSSHKey struct{}

var (
	_ remote.SSHKey = (*harmonyHUKSSSHKey)(nil)
	_ interface {
		SignMessage(context.Context, []byte) ([]byte, error)
	} = (*harmonyHUKSSSHKey)(nil)
)

func defaultRFBDeps() remote.RFBDeps {
	return remote.RFBDeps{SSHKey: &harmonyHUKSSSHKey{}}
}

func parseHUKSP256PublicKeySEC1(raw []byte) ([]byte, error) {
	var point []byte
	switch {
	case len(raw) == 91 && bytes.Equal(raw[:len(p256SPKIPrefix)], p256SPKIPrefix):
		point = raw[26:91]
	case len(raw) == 65 && raw[0] == 0x04:
		point = raw
	default:
		return nil, errors.New("huks public key format unsupported")
	}
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return nil, errors.New("huks public key is not on P-256")
	}
	return append([]byte(nil), point...), nil
}

func (*harmonyHUKSSSHKey) Algorithm() string {
	return harmonySSHECDSAP256
}

func (*harmonyHUKSSSHKey) PublicKeySEC1(ctx context.Context) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	var buf [harmonyHUKSPubBufSize]byte
	var outLen C.uint32_t
	rc := C.ownmesh_huks_export_ssh_pubkey(
		(*C.uint8_t)(unsafe.Pointer(&buf[0])),
		C.uint32_t(len(buf)),
		&outLen,
	)
	if rc != C.OH_HUKS_SUCCESS {
		return nil, fmt.Errorf("huks export public key failed: %d", int32(rc))
	}
	if outLen == 0 || int(outLen) > len(buf) {
		return nil, errors.New("huks exported public key size invalid")
	}
	return parseHUKSP256PublicKeySEC1(buf[:int(outLen)])
}

// SignSHA256 fails closed because the existing HUKS key is configured with
// OH_HUKS_DIGEST_SHA256 and must receive the raw RFC 4252 message via SignMessage.
func (*harmonyHUKSSSHKey) SignSHA256(context.Context, [32]byte) ([]byte, error) {
	return nil, errors.New("huks key requires raw message signing")
}

func (*harmonyHUKSSSHKey) SignMessage(ctx context.Context, data []byte) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if len(data) == 0 || len(data) > harmonyHUKSMaxSignSize {
		return nil, errors.New("huks signing input size invalid")
	}
	var sigBuf [harmonyHUKSSigBufSize]byte
	var outLen C.uint32_t
	rc := C.ownmesh_huks_sign_ssh_message(
		(*C.uint8_t)(unsafe.Pointer(&data[0])),
		C.size_t(len(data)),
		(*C.uint8_t)(unsafe.Pointer(&sigBuf[0])),
		C.uint32_t(len(sigBuf)),
		&outLen,
	)
	if rc != C.OH_HUKS_SUCCESS {
		return nil, fmt.Errorf("huks sign failed: %d", int32(rc))
	}
	if outLen < C.OH_HUKS_SIGNATURE_MIN_SIZE || int(outLen) > len(sigBuf) {
		return nil, errors.New("huks signature size invalid")
	}
	return append([]byte(nil), sigBuf[:int(outLen)]...), nil
}
