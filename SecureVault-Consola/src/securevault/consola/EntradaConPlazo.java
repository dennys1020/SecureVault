package securevault.consola;

import java.io.FilterInputStream;
import java.io.IOException;
import java.net.Socket;
import java.net.SocketTimeoutException;

/**
 * Entrada del socket del cliente con dos tiempos máximos (protección contra Slowloris):
 * entre tramas el cliente puede estar inactivo hasta INACTIVIDAD_MS, pero una vez que llega el primer byte de una
 * trama tiene TIEMPO_MAXIMO_TRAMA_MS para terminarla. Va debajo del BufferedInputStream.
 */
final class EntradaConPlazo extends FilterInputStream {

    static final int INACTIVIDAD_MS = 60 * 1000;

    private static final long TIEMPO_MAXIMO_TRAMA_MS = 10 * 1000L;
    private static final long SIN_PLAZO = Long.MAX_VALUE;
    private static final int FIN_DE_FLUJO = -1;
    private static final String TRAMA_DEMASIADO_LENTA = "la trama no se completó en 10 s";

    private final Socket socket;
    private long plazoDeLaTrama = SIN_PLAZO;

    EntradaConPlazo(Socket socket) throws IOException {
        super(socket.getInputStream());
        this.socket = socket;
        socket.setSoTimeout(INACTIVIDAD_MS);
    }

    @Override
    public int read() throws IOException {
        ajustarTiempoDeEspera();
        int leido = super.read();
        iniciarPlazoSiLlegaronDatos(leido);
        return leido;
    }

    @Override
    public int read(byte[] destino, int desplazamiento, int longitud) throws IOException {
        ajustarTiempoDeEspera();
        int leidos = super.read(destino, desplazamiento, longitud);
        iniciarPlazoSiLlegaronDatos(leidos);
        return leidos;
    }

    /** Se llama al terminar cada trama: el cliente vuelve a tener el tiempo de inactividad completo. */
    void terminarTrama() throws IOException {
        plazoDeLaTrama = SIN_PLAZO;
        socket.setSoTimeout(INACTIVIDAD_MS);
    }

    private void ajustarTiempoDeEspera() throws IOException {
        if (plazoDeLaTrama != SIN_PLAZO) {
            long restante = plazoDeLaTrama - System.currentTimeMillis();
            if (restante <= 0) {
                throw new SocketTimeoutException(TRAMA_DEMASIADO_LENTA);
            }
            socket.setSoTimeout((int) Math.min(restante, INACTIVIDAD_MS));
        }
    }

    private void iniciarPlazoSiLlegaronDatos(int resultado) {
        if (resultado != FIN_DE_FLUJO && plazoDeLaTrama == SIN_PLAZO) {
            plazoDeLaTrama = System.currentTimeMillis() + TIEMPO_MAXIMO_TRAMA_MS;
        }
    }
}
