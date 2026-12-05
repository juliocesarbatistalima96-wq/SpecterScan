# 🛡️ Cybertek - Offensive Security Toolkit

Suíte de ferramentas de reconhecimento de rede e testes de intrusão (Pentest) desenvolvida para automação em ambientes controlados.

## 📌 Sobre o Projeto
O Cybertek foi criado para agilizar as fases iniciais de um engajamento de Red Team, automatizando a descoberta de vulnerabilidades e testes de credenciais.

### 🔍 1. SpecterScan (Reconnaissance & Vulnerability Assessment)
Automatiza o mapeamento de rede, descoberta de hosts ativos, portas abertas e detecção de vulnerabilidades (NSE scripts), exportando um relatório HTML com tema Dark.

### 🔑 2. Brute SSH (Exploitation)
Ferramenta de força bruta para servidores SSH, utilizando dicionários de senhas (wordlists) e a biblioteca Paramiko para estabelecer conexões e validar credenciais.

## 🚀 Tecnologias Utilizadas
*   **Python 3**
*   **Nmap** (Network Mapper)
*   **python-nmap** (Wrapper Python)
*   **Paramiko** (SSH Client)
*   **Colorama** (Terminal colorido)

## ⚙️ Como Instalar
```bash
# 1. Clone o repositório
git clone https://github.com/juliocesarbatistalima96-wq/SpecterScan.git
cd SpecterScan

# 2. Instale as dependências
sudo apt install nmap -y
pip3 install -r requirements.txt --break-system-packages
