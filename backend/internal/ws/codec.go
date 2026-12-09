package ws

import (
	"errors"
	"fmt"

	flatbuffers "github.com/google/flatbuffers/go"
	"github.com/google/uuid"

	"health-vault/backend/internal/wire"
)

const (
	wireProtocolVersion uint16 = 1
	xchachaNonceLen            = 24
	ed25519SigLen              = 64
)

type decodedEnvelope struct {
	Opcode      wire.Opcode
	RequestID   string
	VaultID     string
	PayloadType wire.WsPayload
	SyncReq     *decodedSyncReq
	Blob        *BlobData
}

type decodedSyncReq struct {
	VaultID      uuid.UUID
	SinceSyncSeq uint64
	Limit        uint32
}

// decodeEnvelope safely parses a binary FlatBuffers WsEnvelope frame, guarding against malformed input panics.
func decodeEnvelope(buf []byte) (env *decodedEnvelope, err error) {
	defer func() {
		if r := recover(); r != nil {
			env = nil
			err = fmt.Errorf("malformed flatbuffers frame: %v", r)
		}
	}()

	if len(buf) < 12 || !wire.WsEnvelopeBufferHasIdentifier(buf) {
		return nil, errors.New("invalid wire envelope identifier")
	}

	root := wire.GetRootAsWsEnvelope(buf, 0)
	if root.Version() != wireProtocolVersion {
		return nil, fmt.Errorf("unsupported wire version %d", root.Version())
	}

	out := &decodedEnvelope{
		Opcode:      root.Opcode(),
		RequestID:   string(root.RequestId()),
		VaultID:     string(root.VaultId()),
		PayloadType: root.PayloadType(),
	}

	var tbl flatbuffers.Table
	switch out.PayloadType {
	case wire.WsPayloadNONE:
		return out, nil

	case wire.WsPayloadSyncReq:
		if !root.Payload(&tbl) {
			return nil, errors.New("missing SyncReq payload")
		}
		var req wire.SyncReq
		req.Init(tbl.Bytes, tbl.Pos)
		vid, parseErr := uuid.Parse(string(req.VaultId()))
		if parseErr != nil {
			return nil, errors.New("invalid SyncReq vault_id")
		}
		out.SyncReq = &decodedSyncReq{
			VaultID:      vid,
			SinceSyncSeq: req.SinceSyncSeq(),
			Limit:        req.Limit(),
		}

	case wire.WsPayloadEncryptedBlob:
		if !root.Payload(&tbl) {
			return nil, errors.New("missing EncryptedBlob payload")
		}
		var fb wire.EncryptedBlob
		fb.Init(tbl.Bytes, tbl.Pos)
		blob, parseErr := parseFlatBufferBlob(&fb)
		if parseErr != nil {
			return nil, parseErr
		}
		out.Blob = blob

	default:
		return nil, fmt.Errorf("unsupported client payload type %d", out.PayloadType)
	}

	return out, nil
}

func parseFlatBufferBlob(fb *wire.EncryptedBlob) (*BlobData, error) {
	itemID, err := uuid.Parse(string(fb.ItemId()))
	if err != nil {
		return nil, errors.New("invalid blob item_id")
	}
	vaultID, err := uuid.Parse(string(fb.VaultId()))
	if err != nil {
		return nil, errors.New("invalid blob vault_id")
	}
	senderID, err := uuid.Parse(string(fb.SenderId()))
	if err != nil {
		return nil, errors.New("invalid blob sender_id")
	}

	nonce := copyBytes(fb.NonceBytes())
	if len(nonce) != xchachaNonceLen {
		return nil, errors.New("blob nonce must be 24 bytes")
	}
	sig := copyBytes(fb.SignatureBytes())
	if len(sig) != ed25519SigLen {
		return nil, errors.New("blob signature must be 64 bytes")
	}
	ct := copyBytes(fb.CiphertextBytes())
	if len(ct) == 0 {
		return nil, errors.New("blob ciphertext is required")
	}
	if fb.SeqNum() == 0 {
		return nil, errors.New("blob seq_num must be >= 1")
	}
	keyEpoch := fb.KeyEpoch()
	if keyEpoch == 0 {
		keyEpoch = 1
	}

	return &BlobData{
		Kind:        fb.Kind(),
		ItemID:      itemID,
		VaultID:     vaultID,
		SenderID:    senderID,
		RecordType:  string(fb.RecordType()),
		SeqNum:      fb.SeqNum(),
		SyncSeq:     fb.SyncSeq(),
		KeyEpoch:    keyEpoch,
		Nonce:       nonce,
		Ciphertext:  ct,
		Signature:   sig,
		TimestampMs: fb.TimestampMs(),
		Deleted:     fb.Deleted(),
	}, nil
}

func copyBytes(src []byte) []byte {
	if len(src) == 0 {
		return nil
	}
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}

func buildEncryptedBlob(b *flatbuffers.Builder, d BlobData) flatbuffers.UOffsetT {
	itemIDOff := b.CreateString(d.ItemID.String())
	vaultIDOff := b.CreateString(d.VaultID.String())
	senderIDOff := b.CreateString(d.SenderID.String())
	recTypeOff := b.CreateString(d.RecordType)
	nonceOff := b.CreateByteVector(d.Nonce)
	ctOff := b.CreateByteVector(d.Ciphertext)
	sigOff := b.CreateByteVector(d.Signature)

	wire.EncryptedBlobStart(b)
	wire.EncryptedBlobAddKind(b, d.Kind)
	wire.EncryptedBlobAddItemId(b, itemIDOff)
	wire.EncryptedBlobAddVaultId(b, vaultIDOff)
	wire.EncryptedBlobAddSenderId(b, senderIDOff)
	wire.EncryptedBlobAddRecordType(b, recTypeOff)
	wire.EncryptedBlobAddSeqNum(b, d.SeqNum)
	wire.EncryptedBlobAddSyncSeq(b, d.SyncSeq)
	wire.EncryptedBlobAddKeyEpoch(b, d.KeyEpoch)
	wire.EncryptedBlobAddNonce(b, nonceOff)
	wire.EncryptedBlobAddCiphertext(b, ctOff)
	wire.EncryptedBlobAddSignature(b, sigOff)
	wire.EncryptedBlobAddTimestampMs(b, d.TimestampMs)
	wire.EncryptedBlobAddDeleted(b, d.Deleted)
	return wire.EncryptedBlobEnd(b)
}

func finishEnvelope(b *flatbuffers.Builder, opcode wire.Opcode, requestID, vaultID string, payloadType wire.WsPayload, payloadOff flatbuffers.UOffsetT) []byte {
	reqOff := b.CreateString(requestID)
	vidOff := b.CreateString(vaultID)

	wire.WsEnvelopeStart(b)
	wire.WsEnvelopeAddVersion(b, wireProtocolVersion)
	wire.WsEnvelopeAddOpcode(b, opcode)
	wire.WsEnvelopeAddRequestId(b, reqOff)
	wire.WsEnvelopeAddVaultId(b, vidOff)
	wire.WsEnvelopeAddPayloadType(b, payloadType)
	if payloadOff != 0 {
		wire.WsEnvelopeAddPayload(b, payloadOff)
	}
	envOff := wire.WsEnvelopeEnd(b)
	wire.FinishWsEnvelopeBuffer(b, envOff)
	return copyBytes(b.FinishedBytes())
}

func encodePong(requestID string) []byte {
	b := flatbuffers.NewBuilder(64)
	return finishEnvelope(b, wire.OpcodePONG, requestID, "", wire.WsPayloadNONE, 0)
}

func encodeAck(requestID, vaultID, itemID string, syncSeq uint64) []byte {
	b := flatbuffers.NewBuilder(128)
	itemOff := b.CreateString(itemID)
	wire.AckPayloadStart(b)
	wire.AckPayloadAddItemId(b, itemOff)
	wire.AckPayloadAddSyncSeq(b, syncSeq)
	ackOff := wire.AckPayloadEnd(b)
	return finishEnvelope(b, wire.OpcodeACK, requestID, vaultID, wire.WsPayloadAckPayload, ackOff)
}

func encodeError(requestID, vaultID string, code uint16, message string) []byte {
	b := flatbuffers.NewBuilder(128)
	msgOff := b.CreateString(message)
	wire.ErrorPayloadStart(b)
	wire.ErrorPayloadAddCode(b, code)
	wire.ErrorPayloadAddMessage(b, msgOff)
	errOff := wire.ErrorPayloadEnd(b)
	return finishEnvelope(b, wire.OpcodeERROR, requestID, vaultID, wire.WsPayloadErrorPayload, errOff)
}

func encodeBlobEnvelope(opcode wire.Opcode, requestID string, d BlobData) []byte {
	b := flatbuffers.NewBuilder(256 + len(d.Ciphertext))
	blobOff := buildEncryptedBlob(b, d)
	return finishEnvelope(b, opcode, requestID, d.VaultID.String(), wire.WsPayloadEncryptedBlob, blobOff)
}

func encodeSyncBatch(requestID string, vaultID uuid.UUID, blobs []BlobData, latestSyncSeq uint64, hasMore bool) []byte {
	b := flatbuffers.NewBuilder(512)
	offsets := make([]flatbuffers.UOffsetT, len(blobs))
	for i, blob := range blobs {
		offsets[i] = buildEncryptedBlob(b, blob)
	}
	wire.SyncBatchStartBlobsVector(b, len(offsets))
	for i := len(offsets) - 1; i >= 0; i-- {
		b.PrependUOffsetT(offsets[i])
	}
	blobsVec := b.EndVector(len(offsets))

	vidOff := b.CreateString(vaultID.String())
	wire.SyncBatchStart(b)
	wire.SyncBatchAddVaultId(b, vidOff)
	wire.SyncBatchAddBlobs(b, blobsVec)
	wire.SyncBatchAddLatestSyncSeq(b, latestSyncSeq)
	wire.SyncBatchAddHasMore(b, hasMore)
	batchOff := wire.SyncBatchEnd(b)
	return finishEnvelope(b, wire.OpcodeSYNC_BATCH, requestID, vaultID.String(), wire.WsPayloadSyncBatch, batchOff)
}

func encodeDocSyncUpdate(vaultID, documentID uuid.UUID, syncStatus string, syncedAtMs int64) []byte {
	b := flatbuffers.NewBuilder(192)
	vidOff := b.CreateString(vaultID.String())
	docOff := b.CreateString(documentID.String())
	statusOff := b.CreateString(syncStatus)

	wire.DocSyncUpdateStart(b)
	wire.DocSyncUpdateAddVaultId(b, vidOff)
	wire.DocSyncUpdateAddDocumentId(b, docOff)
	wire.DocSyncUpdateAddSyncStatus(b, statusOff)
	wire.DocSyncUpdateAddSyncedAtMs(b, syncedAtMs)
	updOff := wire.DocSyncUpdateEnd(b)
	return finishEnvelope(b, wire.OpcodeDOC_SYNC_UPDATE, "", vaultID.String(), wire.WsPayloadDocSyncUpdate, updOff)
}
