package identity

// SignaturePurposeAddressBookRecord separates the signed record envelope from
// identity proofs and the NodeKeySet payload's own root signature.
const SignaturePurposeAddressBookRecord SignaturePurpose = "addressbook-record/v1"

// AddressBookRecordSigningPayload supplies only this fixed-purpose signature
// framing to operational signers and verifiers. It exposes no root private key
// and does not provide an unframed root-signing capability.
func AddressBookRecordSigningPayload(message []byte) ([]byte, error) {
	return signaturePayload(SignaturePurposeAddressBookRecord, message)
}
