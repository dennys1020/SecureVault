package securevault.comun;

import java.util.Arrays;

final class CuerpoCifradoComun {

    private static final byte BYTE_CERO = 0;

    private CuerpoCifradoComun() {
    }

    static String cifrar(byte[] llave, Mensaje mensaje, String encabezado) {
        byte[] textoPlano = mensaje.codificar();
        try {
            return CriptoComun.aBase64(CriptoComun.cifrarAesGcm(llave, textoPlano, CriptoComun.aUtf8(encabezado)));
        } finally {
            Arrays.fill(textoPlano, BYTE_CERO);
        }
    }

    static Mensaje descifrar(byte[] llave, String cuerpoBase64, String encabezado) {
        byte[] textoPlano = CriptoComun.descifrarAesGcm(llave, CriptoComun.desdeBase64(cuerpoBase64),
                CriptoComun.aUtf8(encabezado));
        try {
            return Mensaje.decodificar(textoPlano);
        } finally {
            Arrays.fill(textoPlano, BYTE_CERO);
        }
    }
}
