package ackhandler

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/logging"
)

// RecoveryProfile is a local transport policy, not a wire parameter.
type RecoveryProfile struct {
	UseCubic                  bool
	UseBBR                    bool
	PacketReorderingThreshold uint64
}

// NewAckHandler creates a new SentPacketHandler and a new ReceivedPacketHandler.
// clientAddressValidated indicates whether the address was validated beforehand by an address validation token.
// clientAddressValidated has no effect for a client.
func NewAckHandler(
	initialPacketNumber protocol.PacketNumber,
	initialMaxDatagramSize protocol.ByteCount,
	rttStats *utils.RTTStats,
	clientAddressValidated bool,
	enableECN bool,
	pers protocol.Perspective,
	tracer *logging.ConnectionTracer,
	logger utils.Logger,
	profiles ...RecoveryProfile,
) (SentPacketHandler, ReceivedPacketHandler) {
	var profile RecoveryProfile
	if len(profiles) > 0 {
		profile = profiles[0]
	}
	sph := newSentPacketHandler(initialPacketNumber, initialMaxDatagramSize, rttStats, clientAddressValidated, enableECN, pers, tracer, logger, profile.UseCubic, profile.UseBBR)
	if profile.PacketReorderingThreshold >= 3 && profile.PacketReorderingThreshold <= 64 {
		sph.appDataReorderingThreshold = protocol.PacketNumber(profile.PacketReorderingThreshold)
	}
	return sph, newReceivedPacketHandler(sph, logger)
}
