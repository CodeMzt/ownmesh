package authserver

import (
	"context"
	"time"

	"google.golang.org/grpc"

	authproto "github.com/ownmesh/ownmesh/services/egress-agent/internal/gostplugin/authproto"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
)

// GOSTPluginServer implements the GOST v3 external authenticator gRPC plugin
// (github.com/go-gost/plugin/auth/proto, vendored unmodified) on top of the
// same fail-closed control-plane authorizer used by the HY2 helper.
//
// GOST is configured with the pinned plugin address
// unix:///run/ownmesh/egress/gost-auth.sock and type grpc, so GOST never needs
// loopback TCP egress for authentication.
type GOSTPluginServer struct {
	authproto.UnimplementedAuthenticatorServer

	Authorizer Authorizer
	Observer   Observer
	Logger     *logx.Logger
	// ExpectedService, when non-empty, rejects requests for other services.
	ExpectedService string
	// Timeout bounds one authorization call.
	Timeout time.Duration
}

// Authenticate implements proto.AuthenticatorServer.
func (g *GOSTPluginServer) Authenticate(ctx context.Context, req *authproto.AuthenticateRequest) (*authproto.AuthenticateReply, error) {
	start := time.Now()
	reply := &authproto.AuthenticateReply{Ok: false}
	record := func(outcome string) {
		if g.Observer != nil {
			g.Observer.AuthAttempt("socks", outcome, time.Since(start))
		}
	}
	logger := g.Logger
	if logger == nil {
		logger = logx.New(nil, "egress-ctl", logx.LevelInfo)
	}
	if req == nil {
		record(OutcomeRejected)
		return reply, nil
	}
	if g.ExpectedService != "" && req.Service != g.ExpectedService {
		record(OutcomeRejected)
		logger.Warn("gost auth rejected: unexpected service", "service", req.Service)
		return reply, nil
	}
	if req.Username == "" || len(req.Username) > MaxUsernameLen || req.Password == "" || len(req.Password) > MaxPasswordLen {
		record(OutcomeRejected)
		return reply, nil
	}
	timeout := g.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	actx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if g.Authorizer == nil {
		record(OutcomeError)
		return reply, nil
	}
	d, err := g.Authorizer.Authorize(actx, ProtocolSocks, req.Username, req.Password)
	if err == nil && actx.Err() != nil {
		// Defence in depth: a decision that arrives after our deadline must
		// never authorize (the production control client also honours ctx).
		err = actx.Err()
	}
	if err != nil {
		record(OutcomeError)
		logger.Warn("gost auth denied: control check failed", "error", err.Error())
		return reply, nil
	}
	if !d.Allowed {
		record(OutcomeDenied)
		logger.Info("gost auth denied", "protocol", "socks")
		return reply, nil
	}
	record(OutcomeAllowed)
	// The returned id is the canonical OwnMesh device id (for HY2 the same id
	// is printed by the command helper); GOST logs/observer events use it.
	logger.Info("gost auth allowed", "protocol", "socks", "device_id", d.DeviceID, "epoch", d.Epoch)
	return &authproto.AuthenticateReply{Ok: true, Id: d.DeviceID}, nil
}

// NewGOSTGRPCServer creates a gRPC server with conservative message limits.
func NewGOSTGRPCServer(plugin *GOSTPluginServer) *grpc.Server {
	return grpc.NewServer(
		grpc.MaxRecvMsgSize(64*1024),
		grpc.MaxSendMsgSize(64*1024),
		grpc.MaxConcurrentStreams(1024),
	)
}
