package securevault.core.red;

import java.util.concurrent.ConcurrentHashMap;

/** Recuerda los nonces ya vistos dentro de la ventana de tiempo para rechazar tramas repetidas (replay). */
final class RegistroNonces {

    private static final int TAMANO_PARA_PURGAR = 50000;

    private final ConcurrentHashMap<String, Long> vistos = new ConcurrentHashMap<>();
    private final long retencionMs;

    RegistroNonces(long retencionMs) {
        this.retencionMs = retencionMs;
    }

    boolean registrarSiEsNuevo(String nonce, long ahora) {
        if (vistos.size() > TAMANO_PARA_PURGAR) {
            vistos.entrySet().removeIf(entrada -> ahora - entrada.getValue() > retencionMs);
        }
        return vistos.putIfAbsent(nonce, ahora) == null;
    }
}
