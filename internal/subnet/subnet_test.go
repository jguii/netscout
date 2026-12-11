package subnet

import "testing"

func TestCalculate_Example26(t *testing.T) {
	res, err := Calculate("192.168.10.75/26")
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}

	if res.Mask != "255.255.255.192" {
		t.Errorf("Mask = %s; esperado 255.255.255.192", res.Mask)
	}
	if res.Wildcard != "0.0.0.63" {
		t.Errorf("Wildcard = %s; esperado 0.0.0.63", res.Wildcard)
	}
	if res.Network != "192.168.10.64" {
		t.Errorf("Network = %s; esperado 192.168.10.64", res.Network)
	}
	if res.Broadcast != "192.168.10.127" {
		t.Errorf("Broadcast = %s; esperado 192.168.10.127", res.Broadcast)
	}
	if res.FirstHost != "192.168.10.65" {
		t.Errorf("FirstHost = %s; esperado 192.168.10.65", res.FirstHost)
	}
	if res.LastHost != "192.168.10.126" {
		t.Errorf("LastHost = %s; esperado 192.168.10.126", res.LastHost)
	}
	if res.TotalAddresses != 64 {
		t.Errorf("TotalAddresses = %d; esperado 64", res.TotalAddresses)
	}
	if res.UsableHosts != 62 {
		t.Errorf("UsableHosts = %d; esperado 62", res.UsableHosts)
	}
}

func TestCalculate_EdgeCases(t *testing.T) {
	// /32: único host
	r32, err := Calculate("10.0.0.5/32")
	if err != nil {
		t.Fatalf("erro inesperado em /32: %v", err)
	}
	if r32.UsableHosts != 1 || r32.FirstHost != "10.0.0.5" || r32.LastHost != "10.0.0.5" {
		t.Errorf("/32 inesperado: %+v", r32)
	}

	// /31: RFC 3021 ponto-a-ponto
	r31, err := Calculate("10.0.0.5/31")
	if err != nil {
		t.Fatalf("erro inesperado em /31: %v", err)
	}
	if r31.Network != "10.0.0.4" || r31.Broadcast != "10.0.0.5" || r31.UsableHosts != 2 {
		t.Errorf("/31 inesperado: %+v", r31)
	}

	// /0: toda a internet IPv4
	r0, err := Calculate("192.168.1.1/0")
	if err != nil {
		t.Fatalf("erro inesperado em /0: %v", err)
	}
	if r0.Mask != "0.0.0.0" || r0.TotalAddresses != 4294967296 {
		t.Errorf("/0 inesperado: %+v", r0)
	}
}

func TestCalculate_InvalidInputs(t *testing.T) {
	invalids := []string{
		"192.168.1.1",       // sem CIDR
		"192.168.1.256/24",  // octeto > 255
		"192.168.1/24",      // menos de 4 octetos
		"192.168.1.1/33",    // CIDR > 32
		"192.168.1.1/-1",    // CIDR negativo
		"192.168.1.1/+24",   // sinal positivo no CIDR
		"192.168.1.1/08",    // zero à esquerda no CIDR
		"010.168.1.1/24",    // zero à esquerda em octeto (evita ambiguidade octal)
		"192.168.-1.1/24",   // octeto negativo
		"abc.def.ghi.jkl/8", // não numérico
	}

	for _, input := range invalids {
		if _, err := Calculate(input); err == nil {
			t.Errorf("esperava erro para entrada inválida %q, mas retornou nil", input)
		}
	}
}

func TestCheckSameSubnet(t *testing.T) {
	// 192.168.10.75 e 192.168.10.120 em /26 -> ambos na rede 192.168.10.64
	same, err := CheckSameSubnet("192.168.10.75", "192.168.10.120", 26)
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if !same.SameSubnet {
		t.Errorf("esperava que estivessem na mesma sub-rede: %+v", same)
	}

	// 192.168.10.75 (rede .64) e 192.168.10.130 (rede .128) em /26 -> sub-redes diferentes
	diff, err := CheckSameSubnet("192.168.10.75", "192.168.10.130", 26)
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if diff.SameSubnet {
		t.Errorf("esperava sub-redes diferentes: %+v", diff)
	}
	if diff.NetworkA != "192.168.10.64" || diff.NetworkB != "192.168.10.128" {
		t.Errorf("redes calculadas incorretas: A=%s B=%s", diff.NetworkA, diff.NetworkB)
	}
}
