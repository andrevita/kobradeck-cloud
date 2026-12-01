# Anycubic Cloud MV (fork Maker Vita)

Base: `Bob-41/anycubic-plugin` v0.9.4 (MIT), branch `maker-vita`. Plugin do OrcaSlicer instalado como **local**
("Anycubic Cloud MV", v0.10.0). O "Anycubic Cloud" assinado fica **desativado** (os dois usam a porta 5766).

## O que mudou
- **Mapa de cores do ACE**: lê `filament_colour/type/used [g]` e as trocas `T<n>` do G-code, sugere o slot
  (material pesa mais que cor) e manda `ams_info.ams_box_mapping` no pedido de impressão
  (`paint_index`, `ams_index`, `paint_color`, `ams_color`, `material_type`, `filament_used`).
  Formato tirado de hass-anycubic_cloud (só a referência, código escrito do zero).
- **Nada imprime sem confirmar**: Upload and Print do Orca e "imprimir da pasta" sobem o arquivo e esperam o
  cartão "Confirme as cores do ACE" no painel.
- **Painel** no visual do KobraDeck, em PT-BR; seletor de impressora em cartões com as cores do ACE.
- **Bug corrigido**: ao trocar de impressora, os relatórios MQTT da anterior continuavam na tela.

- **Banco de impressões** (`library.json` na pasta do plugin): todo G-code enviado (Upload ou Upload and Print) entra com
  miniatura, tempo, gramas, cores, categoria e o último mapa de cores confirmado. Reimprime pelo id do arquivo na nuvem
  (sem reenviar nem abrir o projeto). Remover do banco não apaga da nuvem.
- **Fila** (`queue.json`): itens do banco com destino (impressora ou "qualquer livre") e cópias; liberação manual no cartão
  da impressora ("Mesa limpa · liberar próxima"). Se o mapa salvo ainda serve para o ACE da impressora, começa direto;
  se mudou, abre o cartão de cores. Liberar não muda a impressora selecionada no painel e recusa impressora ocupada.
- Impressoras sempre visíveis no topo, com hora prevista de término; fila mostra término estimado de cada item.

- **Calculadora de custos** (`costs.json`): custo bruto = (filamento + energia + depreciação) × (1 + falha%);
  preço = custo bruto × markup. Padrão Maker Vita: R$ 100/kg, falha 10%, markup 3×, energia e depreciação 0.
  Aparece na confirmação de cores, no banco e na fila (com total). Ajustes no cartão "Custos".
- MQTT conecta sem o bind ('', 0) do paho (o Orca nunca guardava essa permissão e perguntava a cada abertura).

- **Custo ao fatiar**: o plugin escuta o evento `GCodeExportFinished` do Orca (`on_lifecycle_event`), lê o G-code temporário
  (`<tmp>/orcaslicer_<uid>`, permissão de leitura pedida no carregamento) e mostra o cartão "Último fatiamento"
  com tempo, gramas, custo bruto e preço sugerido.

- **Custo por peça**: soma a extrusão entre `; printing object` / `; stop printing object` de cada objeto; purga, torre e saia
  são divididas na proporção. Peças iguais (mesmo STL) são agrupadas. Aparece no cartão "Último fatiamento" e no banco.
  Tempo por peça é proporcional ao filamento (estimativa).

## Testes
`python3 -I plugin/tests/smoke_test.py` (do autor, ajustado) e `python3 -I plugin/tests/ace_test.py` (novo).

## Instalar / atualizar
`cp plugin/plugin.py dist/anycubic_cloud_mv.py` → no Orca: Plugins › Instalar plugin local, ou copiar por cima de
`~/Library/Application Support/OrcaSlicer/orca_plugins/anycubic_cloud_mv.py/anycubic_cloud_mv.py` e desativar/ativar.
Login: aba Configuração do plugin → token RS256 do Slicer Next → Save & sign in (a janelinha de login não funciona no Orca 2.6.0-dev).

## Pendente
- Testar o mapa de cores numa impressão multicor real na Kobra X (formato veio de Kobra 3/S1).
