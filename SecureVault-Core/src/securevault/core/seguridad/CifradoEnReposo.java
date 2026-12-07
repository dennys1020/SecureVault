package securevault.core.seguridad;

import securevault.comun.Cripto;
import securevault.comun.ExcepcionSeguridad;

import java.nio.charset.StandardCharsets;

/**
 * Cifra campos sensibles con AES-256/GCM antes de guardarlos en MySQL.
 * El nombre de la columna va como dato asociado (AAD): un valor copiado a otra columna no se descifra.
 */
public final class CifradoEnReposo {

    private final byte[] llave;

    public CifradoEnReposo(byte[] llave) {
        if (llave.length != 32) {
            throw new IllegalArgumentException("La llave de cifrado en reposo debe medir 32 bytes");
        }
        this.llave = llave.clone();
    }

    public String cifrar(String columna, byte[] claro) {
        return Cripto.b64(Cripto.cifrarAesGcm(llave, claro, aad(columna)));
    }

    public String cifrarTexto(String columna, String claro) {
        return cifrar(columna, claro.getBytes(StandardCharsets.UTF_8));
    }

    public byte[] descifrar(String columna, String almacenado) {
        try {
            return Cripto.descifrarAesGcm(llave, Cripto.desdeB64(almacenado), aad(columna));
        } catch (ExcepcionSeguridad e) {
            throw new ExcepcionSeguridad("La orden almacenada fue alterada",
                    "no se pudo descifrar la columna " + columna + " (dato modificado en la BD)");
        }
    }

    public String descifrarTexto(String columna, String almacenado) {
        return new String(descifrar(columna, almacenado), StandardCharsets.UTF_8);
    }

    private static byte[] aad(String columna) {
        return Cripto.utf8("securevault.ordenes." + columna);
    }
}
