package securevault.consola;

import java.io.FilterInputStream;
import java.io.IOException;
import java.net.Socket;
import java.net.SocketTimeoutException;

final class EntradaConPlazo extends FilterInputStream {

    static final int TIEMPO_INACTIVIDAD_MILISEGUNDOS = 60 * 1000;

    private static final long MILISEGUNDOS_MAXIMOS_TRAMA = 10 * 1000L;
    private static final long SIN_PLAZO = Long.MAX_VALUE;
    private static final int FIN_DE_FLUJO = -1;
    private static final long SIN_TIEMPO_RESTANTE = 0L;
    private static final String TRAMA_DEMASIADO_LENTA = "la trama no se completó en 10 s";

    private final Socket socket;
    private long plazoTrama = SIN_PLAZO;

    EntradaConPlazo(Socket socket) throws IOException {
        super(socket.getInputStream());
        this.socket = socket;
        socket.setSoTimeout(TIEMPO_INACTIVIDAD_MILISEGUNDOS);
    }

    @Override
    public int read() throws IOException {
        ajustarTiempoEspera();
        int byteLeido = super.read();
        iniciarPlazoSiLleganDatos(byteLeido);
        return byteLeido;
    }

    @Override
    public int read(byte[] bufer, int desplazamiento, int longitud) throws IOException {
        ajustarTiempoEspera();
        int cantidadLeida = super.read(bufer, desplazamiento, longitud);
        iniciarPlazoSiLleganDatos(cantidadLeida);
        return cantidadLeida;
    }

    void terminarTrama() throws IOException {
        plazoTrama = SIN_PLAZO;
        socket.setSoTimeout(TIEMPO_INACTIVIDAD_MILISEGUNDOS);
    }

    private void ajustarTiempoEspera() throws IOException {
        if (plazoTrama != SIN_PLAZO) {
            long milisegundosRestantes = plazoTrama - System.currentTimeMillis();
            if (milisegundosRestantes <= SIN_TIEMPO_RESTANTE) {
                throw new SocketTimeoutException(TRAMA_DEMASIADO_LENTA);
            }
            socket.setSoTimeout((int) Math.min(milisegundosRestantes, TIEMPO_INACTIVIDAD_MILISEGUNDOS));
        }
    }

    private void iniciarPlazoSiLleganDatos(int leerResultado) {
        if (leerResultado != FIN_DE_FLUJO && plazoTrama == SIN_PLAZO) {
            plazoTrama = System.currentTimeMillis() + MILISEGUNDOS_MAXIMOS_TRAMA;
        }
    }
}
