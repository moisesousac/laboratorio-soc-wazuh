# Laboratório de Monitoramento e Defesa Cibernética (SOC / SIEM)

## 1. Apresentação e Objetivo do Projeto

Este projeto apresenta a implementação prática de um **Centro de Operações de Segurança (SOC)** em ambiente virtualizado, utilizando a plataforma **Wazuh SIEM** para o monitoramento contínuo de um servidor controlador de domínio Windows.

O objetivo principal consiste em simular cenários reais de ameaças internas — especificamente o reconhecimento de serviços de rede e ataques de força bruta — para validar a coleta de registros de auditoria (*logs*), a correlação de regras de detecção, a triagem de incidentes e a proposição de medidas de proteção e endurecimento (*hardening*).

---

## 2. Arquitetura e Topologia de Rede

O ambiente foi estruturado no **Oracle VirtualBox** com segmentação de rede dedicada. Utilizou-se uma sub-rede interna isolada (`intnet` — faixa `192.168.10.0/24`) para conter o tráfego ofensivo e assegurar total visibilidade e controle sobre os eventos gerados entre as máquinas virtuais.

| Função no Ambiente | Nome do Host | Sistema Operacional | Endereço IP (Rede Interna) | Serviços e Configurações Ativas |
| :--- | :--- | :--- | :--- | :--- |
| **Servidor SIEM (Defesa)** | `severUbuntu` | Ubuntu Server | `192.168.10.30/24` | Wazuh Manager, Indexer e Dashboard (`v4.14.11`), com portas `1514`, `1515` e `443` liberadas no firewall (UFW). |
| **Servidor Alvo (Monitorado)** | `VM-Teste` | Windows Server 2016 Standard | `192.168.10.10/24` | Controlador de Domínio (`aluno.impacta`), serviços AD/SMB/RDP ativos e Agente Wazuh (`ID 001` — Ativo). |
| **Estação Atacante (Simulação)** | `kali2` | Kali Linux | `192.168.10.20/24` | Ferramentas de enumeração e testes de autenticação (`Nmap` e `THC-Hydra`). |

---

## 3. Implementação e Administração do Ambiente

Durante a preparação da infraestrutura, foram executadas as seguintes etapas técnicas para garantir a estabilidade da operação:

* **Segmentação e Conectividade:** Configuração de interfaces de rede exclusivas na sub-rede `192.168.10.0/24` em todas as máquinas virtuais e habilitação de interface em modo *Bridge* no servidor Ubuntu para acesso administrativo fluido ao painel de monitoramento.
* **Estabilização de Serviços no SIEM:** Diagnóstico e resolução de falhas de tempo limite (*timeout*) na inicialização do serviço `wazuh-manager`, além da contenção de processos em segundo plano (`unattended-upgrades`) para assegurar a disponibilidade contínua do painel analítico.
* **Integração de Telemetria:** Instalação, autenticação e ativação do agente Wazuh (`ID 001`) no Controlador de Domínio `VM-Teste`, estabelecendo o envio criptografado de eventos de segurança pela porta `1514/TCP`.

---

## 4. Execução das Simulações de Ataque

### 4.1. Fase 1: Reconhecimento de Rede e Serviços (MITRE ATT&CK `T1046`)

A partir da estação atacante `kali2` (`192.168.10.20`), realizou-se uma varredura direcionada de portas e identificação de versões de serviços ativos no Controlador de Domínio (`192.168.10.10`), contornando o bloqueio padrão de descoberta por ICMP (`-Pn`):

    sudo nmap -Pn -n -sV -p 53,88,135,139,389,445,3389 192.168.10.10

* **Análise dos Resultados (19h32):** A varredura confirmou a exposição dos serviços essenciais de infraestrutura do Active Directory — DNS (`53`), Kerberos (`88`), MSRPC (`135`), NetBIOS/SMB (`139` e `445`), LDAP (`389`) e **Acesso Remoto RDP (`3389`)**, revelando ainda o nome do domínio (`aluno.impacta`) e do servidor (`VM-TESTE`).

![Varredura de portas e serviços ativos no Controlador de Domínio via Nmap](01-kali-nmap-recon.png)
*Figura 1: Varredura de portas e serviços ativos no Controlador de Domínio via Nmap.*

---

### 4.2. Fase 2: Ataque de Força Bruta via RDP (MITRE ATT&CK `T1110`)

Com a porta `3389/TCP` (serviço de Área de Trabalho Remota — RDP) mapeada como aberta, executou-se um ataque automatizado de dicionário contra a conta administrativa (`Administrator`), utilizando a ferramenta **THC-Hydra** e uma lista personalizada de senhas (`senhas.txt`):

    hydra -V -l Administrator -P senhas.txt 192.168.10.10 rdp -t 4

* **Análise dos Resultados (19h45min28s a 19h45min37s):** O sistema disparou **cinco tentativas consecutivas de autenticação com credenciais inválidas** contra o servidor alvo.

![Execução de cinco tentativas de força bruta contra o serviço RDP via THC-Hydra](02-kali-hydra-bruteforce.png)
*Figura 2: Execução de cinco tentativas de força bruta contra o serviço RDP via THC-Hydra.*

---

## 5. Detecção, Triagem e Análise de Incidentes no SIEM

No painel web do **Wazuh** (módulo *Threat Hunting > Events*), realizou-se a triagem e investigação dos registros coletados mediante a aplicação de filtros específicos (`agent.name: "VM-Teste"` e `rule.id: "60122"`). A filtragem isolou com precisão os **cinco alertas de falha de logon** gerados entre `19h47min19s` e `19h47min21s`.

* **Evento de Auditoria Original (Windows Security Log):** `Event ID 4625` (*Falha de logon de uma conta*).
* **Regra de Detecção Acionada no Wazuh:** `Rule ID 60122` — *Logon Failure - Unknown user or bad password* (Severidade: **Nível 5**).
* **Classificação na Matriz MITRE ATT&CK:** `T1110` (*Brute Force* / Força Bruta) e `T1078` (*Valid Accounts* / Contas Válidas).

### Indicadores de Comprometimento (IoCs) Extraídos:
* **Endereço IP de Origem (Atacante):** `192.168.10.20` (`kali2`)
* **Servidor Alvo:** `VM-Teste` (`192.168.10.10`)
* **Conta Visada:** `Administrator`
* **Comportamento Observado:** Cinco falhas consecutivas de autenticação concentradas em um intervalo de dois segundos.

![Detecção e filtragem dos cinco eventos de falha de logon no painel Threat Hunting do Wazuh](03-wazuh-alertas-60122.png)
*Figura 3: Detecção e filtragem dos cinco eventos de falha de logon (Regra 60122) no painel Threat Hunting do Wazuh.*

---

## 6. Recomendações de Mitigação e Proteção (*Hardening*)

Com base nas evidências coletadas durante a investigação, recomendam-se as seguintes contramedidas técnicas para mitigar esse vetor de ataque em ambientes corporativos de produção:

1. **Política de Bloqueio de Contas:** Implementar, por meio de Diretiva de Grupo (GPO) no Active Directory, o bloqueio temporário automático da conta (por exemplo, durante 15 minutos) após três a cinco tentativas consecutivas de senha incorreta.
2. **Restrição e Proteção do Acesso Remoto (RDP):** Bloquear a exposição direta da porta `3389` em regras de firewall, restringindo o acesso administrativo exclusivamente via Rede Privada Virtual (VPN) corporativa, com Autenticação em Nível de Rede (NLA) e Autenticação Multifator (MFA).
3. **Resposta Ativa Automatizada (*Active Response*):** Habilitar o módulo de resposta ativa do Wazuh para inserir automaticamente regras de bloqueio no firewall do sistema operacional contra endereços IP que ultrapassem o limite tolerado de falhas de autenticação.
 
