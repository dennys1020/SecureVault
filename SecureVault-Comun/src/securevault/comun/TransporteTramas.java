package securevault.comun;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

public final class TransporteTramas {

    private static final int FIN_DE_FLUJO = -1;
    private static final int FIN_DE_LINEA = '\n';
    private static final int RETORNO_DE_CARRO = '\r';
    private static final String CONEXION_CERRADA = "el otro extremo cerró la conexión";
    private static final String TRAMA_DEMASIADO_GRANDE = "trama mayor al tamaño máximo permitido";

    private TransporteTramas() {
    }

    public static byte[] leer(InputStream entrada, int tamanoMaximo) throws IOException {
        ByteArrayOutputStream trama = new ByteArrayOutputStream();
        int leido = entrada.read();
        while (leido != FIN_DE_FLUJO && leido != FIN_DE_LINEA) {
            agregarByte(trama, leido, tamanoMaximo);
            leido = entrada.read();
        }
        if (leido == FIN_DE_FLUJO && trama.size() == 0) {
            throw new EOFException(CONEXION_CERRADA);
        }
        return trama.toByteArray();
    }

    public static void escribir(OutputStream salida, byte[] trama) throws IOException {
        salida.write(trama);
        salida.write(FIN_DE_LINEA);
        salida.flush();
    }

    private static void agregarByte(ByteArrayOutputStream trama, int leido, int tamanoMaximo) {
        if (leido != RETORNO_DE_CARRO) {
            if (trama.size() >= tamanoMaximo) {
                throw ExcepcionSeguridad.conexionRechazada(TRAMA_DEMASIADO_GRANDE);
            }
            trama.write(leido);
        }
    }
}
