package securevault.comun;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

public final class TransporteTramasComun {

    private static final int FIN_DE_FLUJO = -1;
    private static final int SALTO_LINEA = '\n';
    private static final int RETORNO_CARRO = '\r';
    private static final int TAMANO_VACIO = 0;
    private static final String CONEXION_CERRADA = "el otro extremo cerró la conexión";
    private static final String TRAMA_DEMASIADO_GRANDE = "trama mayor al tamaño máximo permitido";

    private TransporteTramasComun() {
    }

    public static byte[] leer(InputStream entrada, int tamanoMaximo) throws IOException {
        ByteArrayOutputStream trama = new ByteArrayOutputStream();
        int byteLeido = entrada.read();
        while (byteLeido != FIN_DE_FLUJO && byteLeido != SALTO_LINEA) {
            agregarByte(trama, byteLeido, tamanoMaximo);
            byteLeido = entrada.read();
        }
        if (byteLeido == FIN_DE_FLUJO && trama.size() == TAMANO_VACIO) {
            throw new EOFException(CONEXION_CERRADA);
        }
        return trama.toByteArray();
    }

    public static void escribir(OutputStream salida, byte[] trama) throws IOException {
        salida.write(trama);
        salida.write(SALTO_LINEA);
        salida.flush();
    }

    private static void agregarByte(ByteArrayOutputStream trama, int byteLeido, int tamanoMaximo) {
        if (byteLeido != RETORNO_CARRO) {
            if (trama.size() >= tamanoMaximo) {
                throw ViolacionSeguridadExcepcion.conexionRechazada(TRAMA_DEMASIADO_GRANDE);
            }
            trama.write(byteLeido);
        }
    }
}
