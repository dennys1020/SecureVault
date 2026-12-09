package securevault.consola;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Rate limiting por IP con token bucket: cada IP tiene una cubeta que se recarga a "peticionesPorSegundo" fichas por
 * segundo hasta una ráfaga máxima. Cada conexión nueva y cada trama consumen una ficha; sin fichas, se rechaza.
 */
final class LimitadorPeticiones {

    private static final double MILISEGUNDOS_POR_SEGUNDO = 1000.0;
    private static final double FICHAS_POR_PETICION = 1.0;
    private static final int CUBETAS_ANTES_DE_PURGAR = 10_000;
    private static final long INACTIVIDAD_PARA_PURGAR_MS = 60 * 1000L;

    private final double fichasPorMilisegundo;
    private final double rafagaMaxima;
    private final Map<String, Cubeta> cubetas = new ConcurrentHashMap<>();

    LimitadorPeticiones(int peticionesPorSegundo, int rafagaMaxima) {
        this.fichasPorMilisegundo = peticionesPorSegundo / MILISEGUNDOS_POR_SEGUNDO;
        this.rafagaMaxima = rafagaMaxima;
    }

    boolean permitir(String ip, long ahora) {
        if (cubetas.size() > CUBETAS_ANTES_DE_PURGAR) {
            cubetas.values().removeIf(cubeta -> cubeta.inactivaDesde(ahora - INACTIVIDAD_PARA_PURGAR_MS));
        }
        return cubetas.computeIfAbsent(ip, nueva -> new Cubeta(ahora)).consumir(ahora);
    }

    private final class Cubeta {

        private double fichas;
        private long ultimaRecarga;

        Cubeta(long ahora) {
            this.fichas = rafagaMaxima;
            this.ultimaRecarga = ahora;
        }

        synchronized boolean consumir(long ahora) {
            fichas = Math.min(rafagaMaxima, fichas + (ahora - ultimaRecarga) * fichasPorMilisegundo);
            ultimaRecarga = ahora;
            boolean hayFicha = fichas >= FICHAS_POR_PETICION;
            if (hayFicha) {
                fichas -= FICHAS_POR_PETICION;
            }
            return hayFicha;
        }

        synchronized boolean inactivaDesde(long limite) {
            return ultimaRecarga < limite;
        }
    }
}
