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

// isGeneveActive reports whether both programs are on a device that exists.
func isGeneveActive(links map[string]*link.Info) bool {
	for _, name := range []string{geneveProgGeneveIngress, geneveProgGeneveEgress} {
		i := links[name]
		if i == nil || i.TCX() == nil || i.TCX().Ifindex == 0 {
			return false
		}
	}
	return true
}

// AttachGeneve adds the label option to the traffic of a Geneve device. All
// nodes need it, because the programs drop packets of governed pods that have no
// valid option. Call SetGeneveKey before.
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
	if err := transact(d.pinPath, func(t *transaction) error { return d.applyGeneve(t, ifindex) }); err != nil {
		return fmt.Errorf("device %s: %w", device.Attrs().Name, err)
	}
	return d.setGeneveActive(1)
}

func (d *Datapath) applyGeneve(t *transaction, ifindex int) error {
	for name, at := range map[string]ebpf.AttachType{
		geneveProgGeneveIngress: ebpf.AttachTCXIngress,
		geneveProgGeneveEgress:  ebpf.AttachTCXEgress,
	} {
		p := d.geneve.Programs[name]
		err := t.apply(attachment{
			name: name, program: p,
			attach: func() (link.Link, error) {
				return link.AttachTCX(link.TCXOptions{Interface: ifindex, Program: p, Attach: at, Anchor: link.Head()})
			},
			inPlace: func(i *link.Info) bool { return i.TCX() != nil && int(i.TCX().Ifindex) == ifindex },
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// DetachGeneve removes the programs from the Geneve device. Direct traffic
// between governed pods then needs the bottom label.
func (d *Datapath) DetachGeneve() error {
	if err := d.setGeneveActive(0); err != nil {
		return err
	}
	for _, name := range []string{geneveProgGeneveIngress, geneveProgGeneveEgress} {
		if err := os.Remove(filepath.Join(d.pinPath, linkDir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("detaching %s: %w", name, err)
		}
	}
	return nil
}

func (d *Datapath) setGeneveActive(active uint32) error {
	if err := d.core.Variables[coreVarGeneveActive].Set(active); err != nil {
		return fmt.Errorf("setting the Geneve state: %w", err)
	}
	return nil
}

// SetGeneveKey adds the key of an epoch. The kernel keeps the keys of two
// consecutive epochs, so an older key than those has no effect.
func (d *Datapath) SetGeneveKey(epoch uint32, key [16]byte, notAfter time.Time) error {
	if d.geneve == nil {
		return errNoTcx
	}
	now, err := bootTime()
	if err != nil {
		return err
	}
	end := now + time.Until(notAfter)
	if end <= now {
		return fmt.Errorf("the Geneve key %d ended at %s", epoch, notAfter)
	}
	m := d.geneve.Maps[geneveMapGeneveKeys]
	var old geneveGeneveKey
	err = m.Lookup(epoch&1, &old)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("reading the Geneve keys: %w", err)
	}
	if err == nil && int32(old.Epoch-epoch) > 0 {
		return nil
	}
	value := geneveGeneveKey{
		Key:        [2]uint64{binary.LittleEndian.Uint64(key[:]), binary.LittleEndian.Uint64(key[8:])},
		NotAfterNs: uint64(end), Epoch: epoch,
	}
	if err := m.Put(epoch&1, value); err != nil {
		return fmt.Errorf("writing the Geneve key %d: %w", epoch, err)
	}
	return nil
}
