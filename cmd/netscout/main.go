package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"netscout/internal/scanner"
	"netscout/internal/server"
	"netscout/internal/subnet"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "subnet":
		runSubnetCLI(os.Args[2:])
	case "scan":
		runScanCLI(os.Args[2:])
	case "serve":
		runServeCLI(os.Args[2:])
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Subcomando desconhecido: %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`NetScout — Ferramenta de Fundamentos de Redes em Go (Nível 1)

Uso:
  netscout <comando> [opções]

Comandos disponíveis:
  subnet   Calcula sub-redes IPv4 bit a bit e verifica se dois IPs estão na mesma sub-rede
  scan     Executa Port Scanner TCP/UDP concorrente com Banner Grabbing e Trace do Handshake
  serve    Inicia a API HTTP em Go (com CORS e Rate Limit) para o front-end React

Exemplos:
  netscout subnet -cidr 192.168.10.75/26
  netscout subnet -cidr 192.168.10.75/26 -check 192.168.10.120
  netscout subnet -ip-a 192.168.10.75 -ip-b 192.168.10.130 -mask 26
  netscout scan -host 127.0.0.1 -ports 80,443,8080 -trace
  netscout scan -host 8.8.8.8 -proto udp -ports 53 -trace
  netscout serve -addr 127.0.0.1:8080`)
}

// runSubnetCLI interpreta flags do subcomando "subnet" usando flag.NewFlagSet.
func runSubnetCLI(args []string) {
	fs := flag.NewFlagSet("subnet", flag.ExitOnError)
	cidrFlag := fs.String("cidr", "", "Endereço no formato IP/CIDR (ex.: 192.168.10.75/26)")
	checkFlag := fs.String("check", "", "Segundo IP opcional para verificar se pertence à mesma sub-rede de -cidr")
	ipAFlag := fs.String("ip-a", "", "Primeiro IP para comparação direta de sub-rede")
	ipBFlag := fs.String("ip-b", "", "Segundo IP para comparação direta de sub-rede")
	maskFlag := fs.Int("mask", -1, "Prefixo CIDR (0-32) usado com -ip-a e -ip-b")

	_ = fs.Parse(args)

	// Permite também passar o IP/CIDR como argumento posicional: `netscout subnet 192.168.10.75/26`
	if *cidrFlag == "" && fs.NArg() > 0 {
		*cidrFlag = fs.Arg(0)
	}

	// Modo 1: comparação direta entre dois IPs (-ip-a, -ip-b, -mask)
	if *ipAFlag != "" || *ipBFlag != "" {
		if *ipAFlag == "" || *ipBFlag == "" || *maskFlag < 0 {
			fmt.Fprintln(os.Stderr, "Erro: para comparar dois IPs, informe -ip-a, -ip-b e -mask (ex.: -ip-a 192.168.10.75 -ip-b 192.168.10.130 -mask 26)")
			os.Exit(1)
		}
		cmp, err := subnet.CheckSameSubnet(*ipAFlag, *ipBFlag, *maskFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Erro: %v\n", err)
			os.Exit(1)
		}
		printSameSubnet(cmp)
		return
	}

	// Modo 2: cálculo completo de IP/CIDR (com verificação opcional de -check)
	if *cidrFlag == "" {
		fmt.Fprintln(os.Stderr, "Erro: informe um IP/CIDR (ex.: netscout subnet 192.168.10.75/26)")
		os.Exit(1)
	}

	res, err := subnet.Calculate(*cidrFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Erro: %v\n", err)
		os.Exit(1)
	}

	printSubnetResult(res)

	if *checkFlag != "" {
		cmp, err := subnet.CheckSameSubnet(res.IP, *checkFlag, res.CIDR)
		if err != nil {
			fmt.Fprintf(os.Stderr, "\nErro ao comparar IP %q: %v\n", *checkFlag, err)
			os.Exit(1)
		}
		fmt.Println()
		printSameSubnet(cmp)
	}
}

func printSubnetResult(r subnet.Result) {
	fmt.Printf("=== NetScout — Calculadora de Sub-redes (%s) ===\n\n", r.Input)

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "IP Informado:\t%s\t(%s)\n", r.IP, r.IPBinary)
	fmt.Fprintf(w, "Máscara (/%d):\t%s\t(%s)\n", r.CIDR, r.Mask, r.MaskBinary)
	fmt.Fprintf(w, "Wildcard (^Mask):\t%s\n", r.Wildcard)
	fmt.Fprintf(w, "Endereço de Rede:\t%s\t(%s)  [IP & Mask]\n", r.Network, r.NetworkBinary)
	fmt.Fprintf(w, "Broadcast:\t%s\t(%s)  [Net | ^Mask]\n", r.Broadcast, r.BroadcastBinary)
	fmt.Fprintf(w, "Primeiro Host:\t%s\n", r.FirstHost)
	fmt.Fprintf(w, "Último Host:\t%s\n", r.LastHost)
	fmt.Fprintf(w, "Total de Endereços:\t%d\n", r.TotalAddresses)
	fmt.Fprintf(w, "Hosts Utilizáveis:\t%d\n", r.UsableHosts)
	_ = w.Flush()
}

func printSameSubnet(c subnet.SameSubnetResult) {
	fmt.Printf("=== Validador de Mesma Sub-rede (/%d — %s) ===\n", c.CIDR, c.Mask)
	fmt.Printf("  IP A: %-15s -> Rede: %s\n", c.IPA, c.NetworkA)
	fmt.Printf("  IP B: %-15s -> Rede: %s\n", c.IPB, c.NetworkB)
	if c.SameSubnet {
		fmt.Println("  Resultado: SIM — estão na MESMA sub-rede (comunicação direta na Camada 2)")
	} else {
		fmt.Println("  Resultado: NÃO — estão em sub-redes DIFERENTES (precisam de roteador/gateway)")
	}
}

// runScanCLI interpreta flags do subcomando "scan" e executa o scanner TCP/UDP.
func runScanCLI(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	hostFlag := fs.String("host", "", "Host ou IP alvo (ex.: 127.0.0.1 ou 8.8.8.8)")
	portsFlag := fs.String("ports", "", "Portas ou intervalos (ex.: 22,80,443 ou 1-1024). Se vazio, usa portas padrão.")
	protoFlag := fs.String("proto", "tcp", "Protocolo de transporte: tcp ou udp")
	timeoutMsFlag := fs.Int("timeout", 1000, "Timeout por porta em milissegundos")
	workersFlag := fs.Int("workers", 50, "Número de goroutines simultâneas no Worker Pool")
	noBannerFlag := fs.Bool("no-banner", false, "Desativa a captura de banner nas portas TCP abertas")
	traceFlag := fs.Bool("trace", false, "Exibe o passo a passo das fases (3-way handshake TCP ou datagrama UDP)")
	onlyOpenFlag := fs.Bool("only-open", false, "Mostra apenas portas no estado open")

	_ = fs.Parse(args)

	if *hostFlag == "" {
		fmt.Fprintln(os.Stderr, "Erro: informe o alvo com -host (ex.: netscout scan -host 127.0.0.1 -ports 80,443)")
		os.Exit(1)
	}

	proto := scanner.Protocol(strings.ToLower(strings.TrimSpace(*protoFlag)))
	if proto != scanner.ProtocolTCP && proto != scanner.ProtocolUDP {
		fmt.Fprintf(os.Stderr, "Erro: protocolo inválido %q (use tcp ou udp)\n", *protoFlag)
		os.Exit(1)
	}

	var ports []int
	var err error
	if strings.TrimSpace(*portsFlag) == "" {
		ports = scanner.DefaultTopPorts(proto)
	} else {
		ports, err = scanner.ParsePorts(*portsFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Erro nas portas: %v\n", err)
			os.Exit(1)
		}
	}

	// Permite cancelar o scan com Ctrl+C de forma limpa via context.Context!
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Printf("Escaneando %s (%s) — %d porta(s) com %d workers (timeout %dms)...\n\n",
		*hostFlag, strings.ToUpper(string(proto)), len(ports), *workersFlag, *timeoutMsFlag)

	report, err := scanner.Scan(ctx, scanner.Config{
		Host:        *hostFlag,
		Protocol:    proto,
		Ports:       ports,
		Timeout:     time.Duration(*timeoutMsFlag) * time.Millisecond,
		Workers:     *workersFlag,
		GrabBanners: !*noBannerFlag,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Erro na varredura: %v\n", err)
		os.Exit(1)
	}

	printScanReport(report, *onlyOpenFlag, *traceFlag)
}

func printScanReport(rep scanner.Report, onlyOpen, showTrace bool) {
	fmt.Printf("=== NetScout — Relatório %s ===\n", strings.ToUpper(string(rep.Protocol)))
	fmt.Printf("Alvo: %s (IP: %s) | Duração: %dms | Portas: %d\n", rep.Host, rep.ResolvedIP, rep.DurationMs, rep.TotalScanned)
	if rep.Protocol == scanner.ProtocolUDP {
		fmt.Printf("Resumo: %d open | %d closed | %d open|filtered\n\n", rep.OpenCount, rep.ClosedCount, rep.OpenFilteredCount)
	} else {
		fmt.Printf("Resumo: %d open | %d closed | %d filtered\n\n", rep.OpenCount, rep.ClosedCount, rep.FilteredCount)
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "PORTA\tSERVIÇO\tESTADO\tLATÊNCIA\tBANNER / RESPOSTA")
	fmt.Fprintln(w, "-----\t-------\t------\t--------\t-----------------")

	shown := 0
	for _, r := range rep.Results {
		if onlyOpen && r.State != scanner.StateOpen {
			continue
		}
		shown++
		banner := r.Banner
		if banner == "" {
			banner = "-"
		}
		fmt.Fprintf(w, "%d/%s\t%s\t%s\t%dms\t%s\n", r.Port, r.Protocol, r.Service, r.State, r.LatencyMs, banner)
	}
	_ = w.Flush()

	if shown == 0 {
		fmt.Println("(nenhuma porta corresponde ao filtro selecionado)")
	}

	if showTrace {
		fmt.Println("\n--- Trace das Fases da Conexão ---")
		for _, r := range rep.Results {
			if onlyOpen && r.State != scanner.StateOpen {
				continue
			}
			fmt.Printf("\nPorta %d/%s (%s) — Estado: %s\n", r.Port, r.Protocol, r.Service, r.State)
			for _, step := range r.Trace {
				fmt.Printf("  [%d] %-16s  %-21s  %s\n", step.Step, step.Direction, step.Packet, step.Detail)
			}
		}
	}
}

// runServeCLI inicia a API HTTP com CORS, Rate Limit, políticas de deploy e graceful shutdown.
func runServeCLI(args []string) {
	defaultAddr := "127.0.0.1:8080"
	if envPort := strings.TrimSpace(os.Getenv("PORT")); envPort != "" {
		defaultAddr = "0.0.0.0:" + envPort
	}

	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addrFlag := fs.String("addr", defaultAddr, "Endereço e porta para o servidor HTTP (ou use env PORT)")
	_ = fs.Parse(args)

	cfg := server.ConfigFromEnv()
	srv := &http.Server{
		Addr:              *addrFlag,
		Handler:           server.NewHandler(cfg),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		fmt.Printf("NetScout API ouvindo em http://%s (policy=%s, trustProxy=%v)\n", *addrFlag, cfg.ScanPolicy, cfg.TrustProxy)
		if cfg.StaticDir != "" {
			fmt.Printf("Servindo front-end estático de: %s\n", cfg.StaticDir)
		}
		fmt.Printf("CORS permitido para: %s\n", strings.Join(cfg.AllowedOrigins, ", "))
		fmt.Printf("Rate Limit: geral %.0f req/min (burst %d) | /api/scan %.0f req/min (burst %d)\n",
			cfg.GeneralReqPerMin, cfg.GeneralBurst, cfg.ScanReqPerMin, cfg.ScanBurst)
		fmt.Println("Pressione Ctrl+C para encerrar.")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "Erro no servidor HTTP: %v\n", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	fmt.Println("\nEncerrando servidor NetScout...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
