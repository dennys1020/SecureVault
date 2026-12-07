package securevault.comun;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;

/**
 * Parte asimétrica del cifrado híbrido: la llave de sesión AES-256 (nueva en cada petición) viaja envuelta con
 * RSA-OAEP usando la llave pública del certificado del proxy; solo la llave privada del proxy puede abrirla.
 * Los parámetros OAEP se fijan explícitamente (SHA-256 también en MGF1) para que cliente y proxy coincidan.
 */
public final class CifradoHibrido {

    public static final int BYTES_LLAVE_SESION = 32;

    private static final String TRANSFORMACION_RSA = "RSA/ECB/OAEPPadding";
    private static final String DIGESTION_OAEP = "SHA-256";
    private static final String FUNCION_MASCARA_OAEP = "MGF1";
    private static final OAEPParameterSpec PARAMETROS_OAEP = new OAEPParameterSpec(DIGESTION_OAEP,
            FUNCION_MASCARA_OAEP, MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private static final String ERROR_AL_ENVOLVER = "No se pudo cifrar la llave de sesión con RSA-OAEP";
    private static final String LLAVE_ILEGIBLE = "la llave de sesión no se pudo descifrar con RSA-OAEP";
    private static final String LLAVE_DE_TAMANO_INCORRECTO = "la llave de sesión no mide 32 bytes";

    private CifradoHibrido() {
    }

    static byte[] generarLlaveSesion() {
        return Cripto.aleatorio(BYTES_LLAVE_SESION);
    }

    public static byte[] envolverLlave(PublicKey llavePublicaProxy, byte[] llaveSesion) {
        try {
            return crearCifradorRsa(Cipher.ENCRYPT_MODE, llavePublicaProxy).doFinal(llaveSesion);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(ERROR_AL_ENVOLVER, e);
        }
    }

    /** Lanza ExcepcionSeguridad si la llave envuelta no se puede abrir con la llave privada o no mide 32 bytes. */
    public static byte[] desenvolverLlave(PrivateKey llavePrivadaProxy, byte[] llaveEnvuelta) {
        byte[] llaveSesion;
        try {
            llaveSesion = crearCifradorRsa(Cipher.DECRYPT_MODE, llavePrivadaProxy).doFinal(llaveEnvuelta);
        } catch (GeneralSecurityException e) {
            throw ExcepcionSeguridad.conexionRechazada(LLAVE_ILEGIBLE);
        }
        if (llaveSesion.length != BYTES_LLAVE_SESION) {
            throw ExcepcionSeguridad.conexionRechazada(LLAVE_DE_TAMANO_INCORRECTO);
        }
        return llaveSesion;
    }

    private static Cipher crearCifradorRsa(int modo, Key llave) throws GeneralSecurityException {
        Cipher cifrador = Cipher.getInstance(TRANSFORMACION_RSA);
        cifrador.init(modo, llave, PARAMETROS_OAEP);
        return cifrador;
    }
}
