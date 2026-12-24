# Contrato de ABI, Memória e Threads (`libemu-stream` v1)

Este documento é normativo para qualquer emulador hospedeiro (Cemu, Citra/Azahar, melonDS) e qualquer implementação de `libemu-stream.dll` / `.so` / `.dylib`.

## 1. Descoberta e Versionamento
- A biblioteca exporta um único símbolo obrigatório: `EmuStream_GetApi(uint32_t requested_version, EmuStreamApi* out_api)`.
- O emulador deve preencher `out_api->struct_size = sizeof(EmuStreamApi)` antes da chamada.
- A biblioteca valida `requested_version == EMU_STREAM_API_VERSION` e `out_api->struct_size >= sizeof(EmuStreamApi)` antes de preencher a tabela de ponteiros.
- Todas as structs extensíveis (`EmuStreamConfig`, `EmuStreamVideoFrame`, `EmuStreamAudioFrame`, `EmuStreamCallbacks`, eventos e `EmuStreamStatus`) possuem `struct_size` como primeiro campo `uint32_t`.
- Tipos C++ (`std::string`, `std::vector`, exceções) **nunca** atravessam a fronteira da DLL.

## 2. Propriedade de Buffers (Memory Ownership)

| Direção | Campo | Dono da memória | Tempo de vida |
|---|---|---|---|
| Emulador → DLL | `EmuStreamVideoFrame::pixels` | Emulador (ex.: staging buffer Vulkan ou PBO mapeado OpenGL) | **Emprestado somente durante `SubmitVideoFrame`.** A DLL **nunca** deve reter o ponteiro após retornar; se precisar processar de forma assíncrona, deve copiar ou subir para GPU dentro da chamada. |
| Emulador → DLL | `EmuStreamAudioFrame::samples` | Emulador (buffer PCM do thread de áudio) | **Emprestado somente durante `SubmitAudioFrame`.** A DLL deve copiar para seu ring buffer antes de retornar. |
| Emulador → DLL | `EmuStreamConfig` / `EmuStreamCallbacks` / `pin` | Emulador | **Emprestados somente durante a chamada.** A DLL faz cópia interna. |
| DLL → Emulador | `EmuStreamTouchEvent`, `EmuStreamGamepadEvent`, `EmuStreamMotionEvent`, `EmuStreamStatus`, `message` | DLL | **Emprestados somente durante o callback.** O emulador deve copiar os dados necessários antes de retornar. |

Nenhuma parte jamais chama `free()`/`delete` em ponteiros alocados pelo outro lado (evita corrupção de heap com CRTs diferentes no Windows).

## 3. Modelo de Threads e Sincronização

| Função / Callback | Thread chamadora | Requisito de concorrência e latência |
|---|---|---|
| `GetInfo`, `Create`, `Destroy`, `Start`, `Stop`, `UpdateConfig`, `SubmitPairingPin`, `UnpairAll`, `GetStatus` | Thread de UI ou thread principal/renderer do emulador | A DLL deve serializar chamadas de controle internamente com mutex. |
| `SubmitVideoFrame` | Thread de renderização do emulador (no Cemu: `LatteThread`) | **Não-bloqueante.** Nunca deve esperar por I/O de rede nem por encoding pesado na thread chamadora. Se a fila interna de encoding estiver cheia, descartar o frame e incrementar `frames_dropped`. |
| `SubmitAudioFrame` | Thread de áudio do emulador (no Cemu: `AXOut`) | **Lock-free ou lock muito curto.** Nunca bloquear por rede. |
| `on_touch`, `on_gamepad`, `on_motion`, `on_status`, `on_log` | Threads internas da DLL (rede/input/encoder) | O emulador deve sincronizar a escrita de estado (mutex/atômicos) e **nunca** chamar `Destroy()` ou descarregar a DLL de dentro de um callback. |

## 4. Sequência Segura de Encerramento (Shutdown)
Para evitar *use-after-free* ou execução de código após `FreeLibrary`/`dlclose`:
1. O emulador desativa primeiro seus sinks (`Renderer::ClearDRCSink()`, sink de áudio) — após isso, nenhuma thread do emulador chamará `SubmitVideoFrame` ou `SubmitAudioFrame`.
2. O emulador chama `api.Stop(handle)` e depois `api.Destroy(handle)`.
3. A biblioteca garante que `Destroy()` faz `join()` em **todas** as threads internas antes de retornar. Após `Destroy()` retornar, **nenhum callback será invocado**.
4. Somente após `Destroy()` retornar o emulador chama `FreeLibrary` / `dlclose`.

## 5. Segurança no Carregamento (Lado do Emulador)
- Carregar exclusivamente do diretório do executável do emulador (nunca procurar em `PATH` ou diretório atual arbitrário).
- No Windows, usar `LoadLibraryExW(fullPath, nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)`.
- Calcular o SHA-256 do arquivo antes do carregamento:
  - Logar sempre o SHA-256 carregado.
  - Se houver um SHA-256 esperado configurado (TOFU na config ou variável `CEMU_EMU_STREAM_SHA256`), recusar o carregamento em caso de divergência.
