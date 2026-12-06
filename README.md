# KobraDeck Cloud — impressoras Anycubic dentro do OrcaSlicer (beta)

![KobraDeck Cloud](assets/banner-1280.png)

**Version:** 0.15.1

Plugin **não oficial** para o OrcaSlicer que conecta as impressoras **Anycubic** (testado na **Kobra X**)
pela mesma nuvem que o app da Anycubic usa. Feito pela [Maker Vita](https://makervita.com), em cima do
plugin *Anycubic Cloud* da Quantum Coders (MIT).

> ⚠️ **Beta.** Usa uma API não oficial da Anycubic, que pode mudar sem aviso. Sem vínculo com a
> Anycubic nem com o OrcaSlicer. Use por sua conta e confira as primeiras camadas das impressões.

## O que ele faz

- **Impressoras sempre à vista**: status, progresso e **hora prevista de término** de cada uma.
- **Imprimir direto do Orca**: o Orca vê o plugin como uma impressora "Octo/Klipper" (`127.0.0.1:5766`).
- **Mapa de cores do ACE**: lê as cores e materiais do G-code, sugere o slot de cada cor e **só imprime
  depois que você confirma** (avisa material diferente, cor sem slot parecido, slot vazio).
- **Câmera** da impressora ao vivo, pausar / continuar / parar com confirmação.
- **Banco de impressões**: todo arquivo enviado fica guardado (na nuvem da Anycubic) com miniatura, tempo,
  gramas e cores. Imprima de novo sem abrir o projeto.
- **Fila**: escolha a impressora (ou "qualquer livre") e as cópias; libere a próxima com
  **"Mesa limpa · liberar próxima"**. Mostra a hora de término de cada item.
- **Calculadora de custos**: filamento (R$/kg), % de falha, markup, energia e depreciação.
  Calcula **assim que você fatia**: a mesa inteira e **cada peça** (ex.: 23 chaveiros → preço por chaveiro).

## Requisitos

- **OrcaSlicer 2.5 ou mais novo** com plugins Python (testado no 2.6.0-dev, macOS).
- Conta **global** da Anycubic com a impressora vinculada e **online**.
- **Modo LAN desligado** na impressora (no modo LAN ela some da nuvem).
- **Anycubic Slicer Next** instalado e logado (é de onde vem o token de acesso).

## Instalar

1. No Orca: **Arquivo › Plugins**. Procure **KobraDeck Cloud** no Plugin Hub ([página na Orca Cloud](https://cloud.orcaslicer.com/app/plugins/plugin-hub/596e384f-7e35-4670-a5f8-ebd9efd5a687)), clique em **Assinar** e marque **Ativar**.
   (Ou baixe `kobradeck_cloud_any.py` nas *Releases* e use **Instalar plugin local**.)
2. Aceite as permissões. Se a aba **KobraDeck** não aparecer, reinicie o Orca.
3. Se o plugin "Anycubic Cloud" original estiver ativo, **desative** (os dois usam a porta 5766).

## Primeiro acesso

1. Abra o Anycubic Slicer Next e faça login.
2. No Orca: **Arquivo › Plugins › KobraDeck Cloud › Configuração**, cole o **token RS256** e clique em **Save & sign in**.
   O token fica nos logs do Slicer Next (`~/Library/Application Support/AnycubicSlicerNext/log` no Mac,
   `%APPDATA%\AnycubicSlicerNext\log` no Windows); a linha começa com `eyJ`. **Sua senha nunca é pedida.**
3. Para imprimir direto do Orca: crie uma **impressora física Octo/Klipper** com host `127.0.0.1:5766` e a chave
   do botão **Copiar chave** do painel. Depois é só **Imprimir › Upload and Print** e confirmar as cores no painel.

## Privacidade

- O token e os dados ficam **só no seu computador**, na pasta do plugin.
- O plugin só fala com os servidores da Anycubic (API, MQTT, armazenamento e câmera). **Sem telemetria.**
- A ponte local escuta apenas em `127.0.0.1` e exige a chave.

## Limitações conhecidas

- Testado só no **macOS** com **Kobra X** + ACE. Windows e Linux devem funcionar, mas não foram testados.
- O mapa de cores segue o formato que o Anycubic Slicer Next usa; confira as primeiras camadas em peças multicor.
- O tempo de troca de cor do ACE não entra na estimativa do Orca.
- Tempo por peça na calculadora é proporcional ao filamento (estimativa).

## Desenvolvimento

- Testes: `cd plugin && python3 -I tests/smoke_test.py && python3 -I tests/ace_test.py`
- Release (publica no Plugin Hub da Orca Cloud via GitHub Actions): `scripts/release.sh X.Y.Z "notas"`

## Créditos e licença

- Base: [Anycubic Cloud for OrcaSlicer](https://github.com/Bob-41/anycubic-plugin) — Quantum Coders, MIT.
- Formato do mapa de cores consultado em [hass-anycubic_cloud](https://github.com/WaresWichall/hass-anycubic_cloud) (código escrito do zero).
- KobraDeck Cloud — Andre Vita / Maker Vita. Licença **MIT** (veja `LICENSE`).

---

## English summary

**KobraDeck Cloud** is an unofficial OrcaSlicer plugin (beta) for Anycubic cloud printers, tested on the
Kobra X with ACE. It adds an always-on printer strip with finish times, direct printing from Orca through a
local OctoPrint-compatible bridge, **ACE colour mapping confirmed before every print**, live camera, a print
library and queue (reprint cloud files without re-slicing), and a cost calculator that prices the whole plate
and **each part** as soon as you slice. The UI is in Brazilian Portuguese for now. Sign-in uses the RS256 token
from Anycubic Slicer Next (your password is never asked); no telemetry. Based on the MIT-licensed
*Anycubic Cloud* plugin by Quantum Coders. Not affiliated with Anycubic or OrcaSlicer.
