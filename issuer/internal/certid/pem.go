package certid

import "encoding/pem"

func pemDecode(b []byte) (*pem.Block, []byte) { return pem.Decode(b) }
