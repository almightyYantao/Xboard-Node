package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/lbsig"
)

// builtinSigningRoots is the set of root public keys this build trusts for
// release signatures, as "kid=base64,kid=base64". Set at build time:
//
//	go build -ldflags "-X main.builtinSigningRoots=root-a=<public key>"
//
// Public keys are not secrets. Empty means the build has none, and the
// operator can supply them through LB_NODE_SIGNING_ROOTS instead.
var builtinSigningRoots string

// signatureMode is how an upgrade treats release signatures.
type signatureMode string

const (
	// No roots are configured: downloads are installed unchecked, as before.
	signatureOff signatureMode = "off"
	// Check and say what failed, but install anyway. For finding out whether
	// releases are being signed properly before relying on it.
	signatureReport signatureMode = "report"
	// Refuse to install, or even run, anything that does not verify.
	signatureEnforce signatureMode = "enforce"
)

// upgradeSigning resolves the roots and the mode for this run.
//
// Roots compiled into the binary win over the environment: the point of
// building them in is that whoever can edit the unit file cannot swap them.
// With roots present the default is enforce — an operator who configured
// roots expects unsigned binaries to be refused, and "report" has to be
// asked for.
func upgradeSigning() (lbsig.Roots, signatureMode, error) {
	spec := strings.TrimSpace(builtinSigningRoots)
	if spec == "" {
		spec = strings.TrimSpace(os.Getenv("LB_NODE_SIGNING_ROOTS"))
	}
	roots, err := lbsig.ParseRoots(spec)
	if err != nil {
		// A typo here must stop the upgrade, not turn checking off.
		return nil, signatureEnforce, err
	}
	if len(roots) == 0 {
		return nil, signatureOff, nil
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("LB_NODE_UPDATE_SIGNATURE")), "report") {
		return roots, signatureReport, nil
	}
	return roots, signatureEnforce, nil
}

// verifyArtifact checks that the file at path carries a root signature for
// purpose "node-binary". envelope is the contents of its .lbsig file.
func verifyArtifact(path, envelope string, roots lbsig.Roots, now time.Time) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if strings.TrimSpace(envelope) == "" {
		return fmt.Errorf("no signature")
	}
	env, err := lbsig.Verify(envelope, "node-binary", body, lbsig.RootKeyFor(roots), now.Unix(), 0)
	if err != nil {
		return err
	}
	fmt.Printf("  signature ok (root %s, signed %s)\n", env.Kid, time.Unix(env.Iat, 0).UTC().Format("2006-01-02 15:04 UTC"))
	return nil
}

// verifyDownload fetches <url>.lbsig and checks the downloaded file against
// it. In report mode a failure is printed and nil is returned.
//
// It must run before the downloaded file is made executable or run: the
// upgrade's own sanity check executes the new binary, and by then an
// unsigned one has already had its chance.
func verifyDownload(path, url string, roots lbsig.Roots, mode signatureMode) error {
	if mode == signatureOff {
		return nil
	}
	sigPath := path + ".lbsig"
	defer os.Remove(sigPath)

	var envelope string
	err := downloadFile(url+".lbsig", sigPath)
	if err == nil {
		var raw []byte
		if raw, err = os.ReadFile(sigPath); err == nil {
			envelope = string(raw)
		}
	}
	if err == nil {
		err = verifyArtifact(path, envelope, roots, time.Now())
	} else {
		err = fmt.Errorf("signature not available: %w", err)
	}
	if err == nil {
		return nil
	}
	if mode == signatureReport {
		fmt.Printf("  WARNING: %s failed signature verification (%v); installing anyway because LB_NODE_UPDATE_SIGNATURE=report\n", url, err)
		return nil
	}
	return fmt.Errorf("%s: release signature check failed: %w", url, err)
}
