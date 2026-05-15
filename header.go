package envector

import (
	"fmt"
	"strings"

	es2pb "github.com/CryptoLabInc/envector-go-sdk/internal/transport/pb/es2"
)

// Marks a server side idempotency rejection
const alreadyExistsPrefix = "ALREADY_EXISTS:"

// Shared by gRPC in SDK which returns ResponseHeader
func checkHeader(rpc string, h *es2pb.ResponseHeader) error {
	if h == nil {
		return nil
	}
	if rc := h.GetReturnCode(); rc != es2pb.ReturnCode_Success {
		if strings.HasPrefix(h.GetErrorMessage(), alreadyExistsPrefix) {
			return fmt.Errorf("envector: %s: %w: %s", rpc, ErrAlreadyExists, h.GetErrorMessage())
		}
		return fmt.Errorf("envector: %s: server returned %s: %s", rpc, rc, h.GetErrorMessage())
	}
	return nil
}
