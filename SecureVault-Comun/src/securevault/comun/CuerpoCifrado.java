package securevault.comun;

import java.util.Arrays;

final class CuerpoCifrado {

    private CuerpoCifrado() {
    }

    static String cifrar(byte[] llave, Mensaje mensaje, String encabezado) {
        byte[] claro = mensaje.codificar();
        try {
            return Cripto.b64(Cripto.cifrarAesGcm(llave, claro, Cripto.utf8(encabezado)));
        } finally {
            Arrays.fill(claro, (byte) 0);
        }
    }

    static Mensaje descifrar(byte[] llave, String cuerpoBase64, String encabezado) {
        byte[] claro = Cripto.descifrarAesGcm(llave, Cripto.desdeB64(cuerpoBase64), Cripto.utf8(encabezado));
        try {
            return Mensaje.decodificar(claro);
        } finally {
            Arrays.fill(claro, (byte) 0);
        }
    }
}
