package securevault.comun;

import java.util.concurrent.ConcurrentHashMap;

final class RegistroNonces {

    private static final int UMBRAL_PURGA = 50000;

    private final ConcurrentHashMap<String, Long> noncesVistos = new ConcurrentHashMap<>();
    private final long milisegundosRetencion;

    RegistroNonces(long milisegundosRetencion) {
        this.milisegundosRetencion = milisegundosRetencion;
    }

    boolean registrarSiEsNuevo(String nonce, long ahora) {
        if (noncesVistos.size() > UMBRAL_PURGA) {
            noncesVistos.entrySet().removeIf(registro -> ahora - registro.getValue() > milisegundosRetencion);
        }
        return noncesVistos.putIfAbsent(nonce, ahora) == null;
    }
}
