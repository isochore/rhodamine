//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
)

var errNoTcx = errors.New("the kernel does not support tcx")

// geneveDevice returns the index of the device of a link, or 0 if the device does
// not exist.
func geneveDevice(i *link.Info) int {
	if i.TCX() == nil {
		return 0
	}
	return int(i.TCX().Ifindex)
}

func toUint32(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// AttachGeneve adds the label option to the traffic of a Geneve device, and reads
// it. SetPeer tells which other nodes do the same. Call SetGeneveKeys before.
func (d *Datapath) AttachGeneve(ifindex int) error {
	if d.geneve == nil {
		return errNoTcx
	}
	device, err := netlink.LinkByIndex(ifindex)
	if err != nil {
		return fmt.Errorf("reading the device %d: %w", ifindex, err)
	}
	if g, ok := device.(*netlink.Geneve); !ok || !g.FlowBased {
		return fmt.Errorf("the device %s is not a Geneve device with external metadata", device.Attrs().Name)
	}
	if err := transact(d.pinPath, func(t *transaction) error {
		return errors.Join(d.applyGeneve(t, geneveProgGeneveIngress, ifindex), d.applyGeneve(t, geneveProgGeneveEgress, ifindex))
	}); err != nil {
		return fmt.Errorf("device %s: %w", device.Attrs().Name, err)
	}
	return errors.Join(d.setGeneve(coreVarGeneveReads, true), d.setGeneve(coreVarGeneveSends, true))
}

func (d *Datapath) applyGeneve(t *transaction, name string, ifindex int) error {
	p, at := d.geneve.Programs[name], ebpf.AttachTCXIngress
	if name == geneveProgGeneveEgress {
		at = ebpf.AttachTCXEgress
	}
	return t.apply(attachment{
		name: name, program: p,
		attach: func() (link.Link, error) {
			return link.AttachTCX(link.TCXOptions{Interface: ifindex, Program: p, Attach: at, Anchor: link.Head()})
		},
		inPlace: func(i *link.Info) bool { return geneveDevice(i) == ifindex },
	})
}

// DetachGeneve stops the program that adds the label option. Direct traffic to
// governed pods then needs the bottom label. The program that reads the option
// stays, because other nodes can continue to send labels for some time.
func (d *Datapath) DetachGeneve() error {
	if err := d.setGeneve(coreVarGeneveSends, false); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(d.pinPath, linkDir, geneveProgGeneveEgress))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("detaching from the Geneve device: %w", err)
	}
	return nil
}

func (d *Datapath) setGeneve(variable string, on bool) error {
	if err := d.core.Variables[variable].Set(toUint32(on)); err != nil {
		return fmt.Errorf("setting %s: %w", variable, err)
	}
	return nil
}

// GeneveKey authenticates the label option in one epoch.
type GeneveKey struct {
	Epoch    uint32
	Key      [16]byte
	NotAfter time.Time
}

// SetGeneveKeys replaces all keys. The kernel has space for one key with an even
// epoch and one key with an odd epoch.
func (d *Datapath) SetGeneveKeys(keys []GeneveKey) error {
	if d.geneve == nil {
		return errNoTcx
	}
	now, err := bootTime()
	if err != nil {
		return err
	}
	values := map[uint32]geneveGeneveKey{}
	for _, k := range keys {
		index := k.Epoch & 1
		if other, ok := values[index]; ok {
			return fmt.Errorf("the Geneve keys %d and %d need the same space", other.Epoch, k.Epoch)
		}
		values[index] = geneveGeneveKey{
			Key:        [2]uint64{binary.LittleEndian.Uint64(k.Key[:]), binary.LittleEndian.Uint64(k.Key[8:])},
			NotAfterNs: uint64(max(0, now+time.Until(k.NotAfter))), Epoch: k.Epoch,
		}
	}
	// Until the new key is there, the old one signs.
	m := d.geneve.Maps[geneveMapGeneveKeys]
	for index, v := range values {
		if err := d.put(m, index, v); err != nil {
			return fmt.Errorf("writing the Geneve key %d: %w", v.Epoch, err)
		}
	}
	for index := range uint32(2) {
		if _, ok := values[index]; ok {
			continue
		}
		d.settled = false
		if err := deleteKeys(m, []uint32{index}); err != nil {
			return err
		}
	}
	return nil
}
