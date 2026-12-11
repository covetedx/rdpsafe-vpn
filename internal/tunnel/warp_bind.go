package tunnel

import "golang.zx2c4.com/wireguard/conn"

type reservedBind struct {
	conn.Bind
	reserved [3]byte
}

func NewReservedBind(inner conn.Bind, reserved [3]byte) conn.Bind {
	return &reservedBind{
		Bind:     inner,
		reserved: reserved,
	}
}

func (b *reservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, pkt := range bufs {
		if len(pkt) >= 4 {
			pkt[1] = b.reserved[0]
			pkt[2] = b.reserved[1]
			pkt[3] = b.reserved[2]
		}
	}
	return b.Bind.Send(bufs, ep)
}

func (b *reservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		orig := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := orig(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] >= 4 {
					packets[j][1] = 0
					packets[j][2] = 0
					packets[j][3] = 0
				}
			}
			return n, err
		}
	}
	return wrapped, actualPort, nil
}
