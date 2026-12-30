package ifstat

import "testing"

const sample = `Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                       6858267     0 5370652690  6858267     0 5370652690     0
lo0        16384 127           127.0.0.1        6858267     - 5370652690  6858267     - 5370652690     -
en0        1500  <Link#11>   a4:83:e7:11:22:33  1000     0     99999     2000     0      88888     0
en0        1500  192.168.1     192.168.1.24      1000     -     99999     2000     -      88888     -
utun4      1400  <Link#20>                         10     0      1234       20     0        567     0
utun4      1400  10.8.0/24     10.8.0.19            10     -      1234       20     -        567     -
`

func TestParseNetstat(t *testing.T) {
	got := Parse(sample)
	if got["utun4"] != (Counters{Rx: 1234, Tx: 567}) {
		t.Errorf("utun4 = %+v", got["utun4"])
	}
	if got["en0"] != (Counters{Rx: 99999, Tx: 88888}) {
		t.Errorf("en0 = %+v", got["en0"])
	}
	if len(got) != 3 {
		t.Errorf("got %d interfaces: %+v", len(got), got)
	}
}
