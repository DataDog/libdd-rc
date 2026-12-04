//go:build rcx509_fips

package libddrcffi

// Link the AWS-LC FIPS crypto library built by rc-crypto's default "fips"
// feature. Builds without the rcx509_fips tag link a librc_x509_ffi built with
// the "non-fips" feature, which has no such library.

/*
#cgo LDFLAGS: -laws_lc_fips_crypto
*/
import "C"
