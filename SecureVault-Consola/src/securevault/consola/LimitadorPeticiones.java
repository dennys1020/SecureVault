package securevault.consola;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

final class LimitadorPeticiones {

    private static final double MILISEGUNDOS_POR_SEGUNDO = 1000.0;
    private static final double TOKENS_POR_PETICION = 1.0;
    private static final int CUBETAS_ANTES_DE_PURGAR = 10_000;
    private static final long MILISEGUNDOS_INACTIVIDAD_PARA_PURGAR = 60 * 1000L;

    private final double tokensPorMilisegundo;
    private final double rafagaMaxima;
    private final Map<String, CubetaTokens> cubetasPorIp = new ConcurrentHashMap<>();

    LimitadorPeticiones(int peticionesPorSegundo, int rafagaMaxima) {
        this.tokensPorMilisegundo = peticionesPorSegundo / MILISEGUNDOS_POR_SEGUNDO;
        this.rafagaMaxima = rafagaMaxima;
    }

    boolean intentarAdquirir(String direccionIp, long ahora) {
        if (cubetasPorIp.size() > CUBETAS_ANTES_DE_PURGAR) {
            cubetasPorIp.values()
                    .removeIf(cubeta -> cubeta.estaInactivoDesde(ahora - MILISEGUNDOS_INACTIVIDAD_PARA_PURGAR));
        }
        return cubetasPorIp.computeIfAbsent(direccionIp, nuevaDireccionIp -> new CubetaTokens(ahora))
                .intentarConsumir(ahora);
    }

    private final class CubetaTokens {

        private double tokens;
        private long ultimaRecarga;

        CubetaTokens(long ahora) {
            this.tokens = rafagaMaxima;
            this.ultimaRecarga = ahora;
        }

        synchronized boolean intentarConsumir(long ahora) {
            tokens = Math.min(rafagaMaxima, tokens + (ahora - ultimaRecarga) * tokensPorMilisegundo);
            ultimaRecarga = ahora;
            boolean tieneToken = tokens >= TOKENS_POR_PETICION;
            if (tieneToken) {
                tokens -= TOKENS_POR_PETICION;
            }
            return tieneToken;
        }

        synchronized boolean estaInactivoDesde(long limite) {
            return ultimaRecarga < limite;
        }
    }
}
