# 🛡️ Cybertek - SpecterScan

Ferramenta de reconhecimento de rede e análise de vulnerabilidades automatizada.

## 📌 Sobre o Projeto
O SpecterScan foi desenvolvido para automatizar a fase de reconhecimento em testes de intrusão (Pentest). Ele utiliza a engine do **Nmap** para mapear hosts ativos na rede, identificar portas abertas, detectar o Sistema Operacional (OS Fingerprinting) e realizar verificações de vulnerabilidades utilizando a engine NSE (`--script vuln`).

Todo o resultado é exportado em um relatório **HTML interativo com tema Dark** (estilo hacker), formatado para apresentação executiva e técnica.

## 🚀 Tecnologias Utilizadas
*   **Python 3**
*   **Nmap** (Network Mapper)
*   **python-nmap** (Wrapper Python)
*   **Colorama** (Terminal colorido)

## ⚙️ Como Instalar
```bash
# 1. Clone o repositório
git clone https://github.com/juliocesarbatistalima96-wq/SpecterScan.git
cd SpecterScan

# 2. Instale as dependências
sudo apt install nmap -y
pip3 install -r requirements.txt --break-system-packages
