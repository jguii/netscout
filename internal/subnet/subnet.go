package subnet

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Result guarda todos os dados calculados de uma sub-rede IPv4.
// As tags `json:"..."` dizem ao Go qual nome usar quando transformarmos
// essa struct em JSON para enviar ao front-end React.
type Result struct {
	Input           string `json:"input"`
	IP              string `json:"ip"`
	CIDR            int    `json:"cidr"`
	Mask            string `json:"mask"`
	Wildcard        string `json:"wildcard"`
	Network         string `json:"network"`
	Broadcast       string `json:"broadcast"`
	FirstHost       string `json:"firstHost"`
	LastHost        string `json:"lastHost"`
	TotalAddresses  uint64 `json:"totalAddresses"`
	UsableHosts     uint64 `json:"usableHosts"`
	IPBinary        string `json:"ipBinary"`
	MaskBinary      string `json:"maskBinary"`
	NetworkBinary   string `json:"networkBinary"`
	BroadcastBinary string `json:"broadcastBinary"`
}

// SameSubnetResult representa o resultado da verificação se dois IPs
// pertencem à mesma sub-rede dada uma máscara CIDR.
type SameSubnetResult struct {
	IPA        string `json:"ipA"`
	IPB        string `json:"ipB"`
	CIDR       int    `json:"cidr"`
	Mask       string `json:"mask"`
	NetworkA   string `json:"networkA"`
	NetworkB   string `json:"networkB"`
	SameSubnet bool   `json:"sameSubnet"`
}

// ParseIPv4 converte um endereço IPv4 em texto (ex.: "192.168.10.75")
// para um único inteiro sem sinal de 32 bits (uint32), sem usar net.ParseIP.
func ParseIPv4(ipStr string) (uint32, error) {
	ipStr = strings.TrimSpace(ipStr)
	parts := strings.Split(ipStr, ".")
	if len(parts) != 4 {
		return 0, fmt.Errorf("IPv4 inválido %q: esperado 4 octetos separados por ponto", ipStr)
	}

	var ip uint32
	for _, part := range parts {
		if part == "" {
			return 0, fmt.Errorf("IPv4 inválido %q: octeto vazio", ipStr)
		}
		if len(part) > 1 && part[0] == '0' {
			return 0, fmt.Errorf("IPv4 inválido %q: octeto %q não pode ter zero à esquerda", ipStr, part)
		}
		// ParseUint(..., 10, 8) já garante base 10 e intervalo [0..255],
		// rejeitando números negativos e sinais como "+1".
		octet, err := strconv.ParseUint(part, 10, 8)
		if err != nil {
			return 0, fmt.Errorf("IPv4 inválido %q: octeto %q fora do intervalo 0-255", ipStr, part)
		}

		// Desloca os bits acumulados 8 posições para a esquerda e encaixa o novo octeto com OR (|).
		ip = (ip << 8) | uint32(octet)
	}

	return ip, nil
}

// FormatIPv4 faz o caminho inverso: extrai cada octeto de um uint32
// usando deslocamento para a direita (>>) e máscara 0xFF (AND com 11111111).
func FormatIPv4(ip uint32) string {
	o1 := (ip >> 24) & 0xFF
	o2 := (ip >> 16) & 0xFF
	o3 := (ip >> 8) & 0xFF
	o4 := ip & 0xFF
	return fmt.Sprintf("%d.%d.%d.%d", o1, o2, o3, o4)
}

// FormatBinary formata um uint32 como 4 octetos em binário (ótimo para visualizar os bits).
func FormatBinary(ip uint32) string {
	return fmt.Sprintf(
		"%08b.%08b.%08b.%08b",
		(ip>>24)&0xFF,
		(ip>>16)&0xFF,
		(ip>>8)&0xFF,
		ip&0xFF,
	)
}

// cidrToMask gera a máscara de 32 bits para um prefixo CIDR (0 a 32).
// Ex.: /26 -> 26 bits '1' seguidos de 6 bits '0' (11111111.11111111.11111111.11000000).
func cidrToMask(cidr int) (uint32, error) {
	if cidr < 0 || cidr > 32 {
		return 0, fmt.Errorf("CIDR inválido /%d: deve estar entre 0 e 32", cidr)
	}
	if cidr == 0 {
		return 0, nil
	}
	// 0xFFFFFFFF tem todos os 32 bits ligados (1).
	// Deslocando (32 - cidr) bits para a esquerda, entram zeros pela direita.
	return uint32(0xFFFFFFFF) << uint(32-cidr), nil
}

// Calculate recebe uma string "IP/CIDR" (ex.: "192.168.10.75/26")
// e calcula todas as informações da sub-rede usando apenas operações bit a bit.
func Calculate(cidrInput string) (Result, error) {
	cleaned := strings.TrimSpace(cidrInput)
	parts := strings.Split(cleaned, "/")
	if len(parts) != 2 {
		return Result{}, errors.New("formato inválido: use IP/CIDR (ex.: 192.168.10.75/26)")
	}

	ip, err := ParseIPv4(parts[0])
	if err != nil {
		return Result{}, err
	}

	cidrPart := strings.TrimSpace(parts[1])
	if len(cidrPart) > 1 && cidrPart[0] == '0' {
		return Result{}, fmt.Errorf("prefixo CIDR inválido %q: não use zero à esquerda", parts[1])
	}
	cidrVal, err := strconv.ParseUint(cidrPart, 10, 8)
	if err != nil {
		return Result{}, fmt.Errorf("prefixo CIDR inválido %q: deve ser um número inteiro entre 0 e 32", parts[1])
	}
	cidr := int(cidrVal)

	mask, err := cidrToMask(cidr)
	if err != nil {
		return Result{}, err
	}

	// Em Go, o operador NOT bit a bit (inversão de bits) é `^` (diferente do `~` no Java/C).
	wildcard := ^mask

	// Endereço de rede: zera os bits de host mantendo apenas os bits de rede (IP AND Mask).
	network := ip & mask

	// Endereço de broadcast: liga todos os bits de host (Network OR Wildcard).
	broadcast := network | wildcard

	// Total de endereços = 2^(32 - cidr). Usamos uint64 porque /0 tem 2^32 = 4.294.967.296.
	totalAddresses := uint64(1) << uint(32-cidr)

	var firstHost, lastHost uint32
	var usableHosts uint64

	switch cidr {
	case 32:
		// /32 representa um único host específico.
		firstHost = network
		lastHost = network
		usableHosts = 1
	case 31:
		// RFC 3021: redes /31 são usadas em links ponto-a-ponto (os 2 IPs são utilizáveis).
		firstHost = network
		lastHost = broadcast
		usableHosts = 2
	default:
		firstHost = network + 1
		lastHost = broadcast - 1
		usableHosts = totalAddresses - 2
	}

	return Result{
		Input:           cleaned,
		IP:              FormatIPv4(ip),
		CIDR:            cidr,
		Mask:            FormatIPv4(mask),
		Wildcard:        FormatIPv4(wildcard),
		Network:         FormatIPv4(network),
		Broadcast:       FormatIPv4(broadcast),
		FirstHost:       FormatIPv4(firstHost),
		LastHost:        FormatIPv4(lastHost),
		TotalAddresses:  totalAddresses,
		UsableHosts:     usableHosts,
		IPBinary:        FormatBinary(ip),
		MaskBinary:      FormatBinary(mask),
		NetworkBinary:   FormatBinary(network),
		BroadcastBinary: FormatBinary(broadcast),
	}, nil
}

// CheckSameSubnet verifica se dois endereços IPv4 estão na mesma sub-rede
// para o prefixo CIDR informado, comparando (ipA & mask) == (ipB & mask).
func CheckSameSubnet(ipAStr, ipBStr string, cidr int) (SameSubnetResult, error) {
	ipA, err := ParseIPv4(ipAStr)
	if err != nil {
		return SameSubnetResult{}, fmt.Errorf("primeiro IP inválido: %w", err)
	}
	ipB, err := ParseIPv4(ipBStr)
	if err != nil {
		return SameSubnetResult{}, fmt.Errorf("segundo IP inválido: %w", err)
	}

	mask, err := cidrToMask(cidr)
	if err != nil {
		return SameSubnetResult{}, err
	}

	netA := ipA & mask
	netB := ipB & mask

	return SameSubnetResult{
		IPA:        FormatIPv4(ipA),
		IPB:        FormatIPv4(ipB),
		CIDR:       cidr,
		Mask:       FormatIPv4(mask),
		NetworkA:   FormatIPv4(netA),
		NetworkB:   FormatIPv4(netB),
		SameSubnet: netA == netB,
	}, nil
}
