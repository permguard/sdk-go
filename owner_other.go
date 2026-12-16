// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package permguard

import "os"

// fileOwner is unknown where files have no Unix owner.
func fileOwner(os.FileInfo) (uint32, bool) { return 0, false }
