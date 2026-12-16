// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/grpc/codes"
)

// CodeUnreachable is a Plane the client could not reach, whatever kept it from answering: a
// refused, reset or closed connection, a name that does not resolve, a TLS handshake that fails.
// With CodeTimeout, class ClassUnavailable, it is the refusal of a call that failed in the client,
// the same on HTTP and gRPC and in every Permguard SDK (BUG-0284). A caller's own cancellation is
// not a refusal: it is the context's error.
const CodeUnreachable = "unreachable"

// The Planes a client reaches, as its refusals name them.
const (
	dataPlaneNamed      = "the data plane"
	authorityPlaneNamed = "the Authority Plane"
	platformPlaneNamed  = "the Platform Plane"
)

// clientFailure is the refusal of a call to `plane` that failed in the client: a timeout, or a
// Plane that could not be reached. The caller's own cancellation is answered with the context's
// error.
func clientFailure(ctx context.Context, plane string, err error) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	var timeout interface{ Timeout() bool }
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &timeout) && timeout.Timeout()) {
		return &Refusal{
			Class:   ClassUnavailable,
			Code:    CodeTimeout,
			Message: plane + " did not answer within the call's timeout",
		}
	}
	return &Refusal{
		Class:   ClassUnavailable,
		Code:    CodeUnreachable,
		Message: fmt.Sprintf("%s could not be reached: %v", plane, err),
	}
}

// Refusal is a structured error: a Plane's refusal, or the client's own. A deny is not a Refusal:
// it is a successful EvaluateResponse whose Decision is false.
type Refusal struct {
	Class      string     `json:"class"`
	Code       string     `json:"code"`
	Message    string     `json:"message"`
	HTTPStatus int        `json:"-"`
	GRPCCode   codes.Code `json:"-"`
}

func (r *Refusal) Error() string {
	if r == nil {
		return ""
	}
	if r.Code == "" {
		return r.Message
	}
	return fmt.Sprintf("%s: %s", r.Code, r.Message)
}
