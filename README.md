# VeniceCut

## Descrição
VeniceCut é uma ferramenta de controle total da rede local que permite:
- ARP spoofing para interceptação de tráfego
- Monitoramento em tempo real do tráfego de rede
- Bloqueio e limitação de banda por dispositivo
- Identificação de dispositivos e fingerprinting
- Interceptação de conteúdo HTTP/HTTPS (com proxy transparente)
- Exportação de dados em formato HAR e CSV

## Requisitos
- Python 3.14+
- Windows 11 ou Linux
- Npcap (modo WinPcap API-compatible) ou tcpdump/libpcap
- Interface de rede com suporte a pacotes raw (Wi-Fi ou Ethernet)
- Permissões de administrador/root

## Instalação
1. Instale as dependências:
   ```
   pip install -r requirements.txt
   ```

2. Certifique-se de ter o Npcap instalado no Windows ou libpcap no Linux.

## Uso
Execute o programa como administrador:
```
python venicut.py -i "Nome_da_Interface"
```

### Argumentos disponíveis:
- `-i, --iface`: Especifica a interface de rede
- `-g, --gateway`: Define o IP do gateway manualmente
- `-m, --mac`: Define o MAC do gateway manualmente
- `-n, --net`: Define a rede CIDR manualmente
- `--total`: Define o limite total de banda em kbit/s (padrão: 200000)
- `--fwd`: Define o método de encaminhamento (auto, python, sistema)
- `--list-ifaces`: Lista todas as interfaces disponíveis

### Exemplo:
```
python venicut.py -i "Wi-Fi" -g 192.168.1.1 -m f4:3b:d8:5c:55:e9
```

## Funcionalidades

### Monitoramento de Rede
- Descoberta automática de dispositivos na rede
- Visualização em tempo real do tráfego de entrada e saída
- Identificação de fabricantes e modelos de dispositivos
- Detecção de atividade suspeita

### Controle de Tráfego
- **Espionar**: Intercepta o tráfego do dispositivo sem interromper a conexão
- **Limitar**: Impõe um limite de banda específica para um dispositivo
- **Bloquear**: Bloqueia completamente o acesso à internet do dispositivo
- **Expulsar**: Desconecta temporariamente um dispositivo da rede
- **Modo Forte**: Bloqueia protocolos criptografados como QUIC/DoT para forçar tráfego legível

### Interceptação de Conteúdo
- **Proxy Transparente**: Redireciona tráfego HTTP/HTTPS para mitmproxy
- **Extração de URLs**: Captura URLs completas de navegação
- **Headers HTTP**: Visualização de cabeçalhos HTTP
- **Exportação HAR**: Exporta requisições em formato HAR para análise

### Visualização e Relatórios
- Interface gráfica intuitiva com Tkinter
- Aba de navegação com histórico de URLs acessadas
- Aba de domínios bloqueados
- Aba de registro com logs detalhados
- Exportação de dados em formato CSV

## Solução de Problemas

### Problemas Comuns

#### 1. O programa não inicia com "Rode como administrador/root"
Certifique-se de executar o programa com privilégios administrativos:
- No Windows: Clique com botão direito → "Executar como administrador"
- No Linux: Use `sudo python venicut.py`

#### 2. Erro "Nao consegui o MAC do roteador"
Tente especificar manualmente o MAC do gateway com o argumento `-m`:
```
python venicut.py -i "Wi-Fi" -m "f4:3b:d8:5c:55:e9"
```

#### 3. Baixa performance do relay em Wi-Fi
O relay em Python sobre Wi-Fi tem limitações de desempenho (5-15 Mbit/s).
Para melhor performance:
- Use interface Ethernet quando possível
- Considere usar o modo de encaminhamento do sistema (`--fwd sistema`)

#### 4. HTTPS mostra apenas domínio, não URL completa
Por padrão, HTTPS esconde o caminho da URL. Para obter URLs completas:
- Ative o proxy transparente
- Instale o certificado CA do mitmproxy nos dispositivos alvo

#### 5. Dispositivo perde conexão ao espionar
Isso pode ocorrer quando:
- O proxy transparente está ativo mas não configurado corretamente
- Há conflito com outras ferramentas de rede
- O dispositivo não consegue acessar o proxy local

Para monitorar sem interromper a conexão:
- Não ative o proxy transparente inicialmente
- Use apenas o modo de escuta passiva

## Arquitetura

### Componentes Principais
1. **Engine**: Core do programa com todas as funcionalidades de rede
2. **Shaper**: Gerenciamento de qualidade de serviço (QoS)
3. **App**: Interface gráfica com Tkinter
4. **HttpInterceptor**: Interceptador de requisições HTTP/HTTPS

### Fluxo de Dados
```
Dispositivo → [ARP Spoofing] → VeniceCut → [Relay/Forwarding] → Internet
                    ↓
              [Sniffer Thread] → Análise de Pacotes → Interface Gráfica
                    ↓
              [Proxy Transparente] → mitmproxy → Interceptação de Conteúdo
```

## Segurança e Ética

Este software deve ser usado apenas em redes onde você tem autorização explícita para realizar testes de segurança. O uso não autorizado pode violar leis de privacidade e segurança cibernética.

## Contribuição

Contribuições são bem-vindas! Por favor, abra uma issue para discutir mudanças importantes antes de enviar um pull request.

## Licença

Este projeto é distribuído sob a licença MIT. Veja o arquivo LICENSE para mais detalhes.