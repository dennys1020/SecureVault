package securevault.comun;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

public final class CifradoHibridoComun {

    public static final int BYTES_LLAVE_SESION = 32;

    private static final String TRANSFORMACION_RSA = "RSA/ECB/OAEPPadding";
    private static final String RESUMEN_OAEP = "SHA-256";
    private static final String FUNCION_MASCARA_OAEP = "MGF1";
    private static final OAEPParameterSpec PARAMETROS_OAEP = new OAEPParameterSpec(RESUMEN_OAEP,
            FUNCION_MASCARA_OAEP, MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private static final String ERROR_ENVOLTURA = "No se pudo cifrar la llave de sesión con RSA-OAEP";
    private static final String LLAVE_ILEGIBLE = "la llave de sesión no se pudo descifrar con RSA-OAEP";
    private static final String TAMANO_LLAVE_INCORRECTO = "la llave de sesión no mide 32 bytes";

    private CifradoHibridoComun() {
    }

    public static byte[] envolverLlave(PublicKey llavePublicaProxy, byte[] llaveSesion) {
        try {
            return crearCifradorRsa(Cipher.ENCRYPT_MODE, llavePublicaProxy).doFinal(llaveSesion);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(ERROR_ENVOLTURA, e);
        }
    }

    public static byte[] desenvolverLlave(PrivateKey llavePrivadaProxy, byte[] llaveEnvuelta) {
        byte[] llaveSesion;
        try {
            llaveSesion = crearCifradorRsa(Cipher.DECRYPT_MODE, llavePrivadaProxy).doFinal(llaveEnvuelta);
        } catch (GeneralSecurityException e) {
            throw ViolacionSeguridadExcepcion.conexionRechazada(LLAVE_ILEGIBLE);
        }
        if (llaveSesion.length != BYTES_LLAVE_SESION) {
            throw ViolacionSeguridadExcepcion.conexionRechazada(TAMANO_LLAVE_INCORRECTO);
        }
        return llaveSesion;
    }

    static byte[] generarLlaveSesion() {
        return CriptoComun.generarBytesAleatorios(BYTES_LLAVE_SESION);
    }

    private static Cipher crearCifradorRsa(int modoCifrado, Key llave) throws GeneralSecurityException {
        Cipher cifrador = Cipher.getInstance(TRANSFORMACION_RSA);
        cifrador.init(modoCifrado, llave, PARAMETROS_OAEP);
        return cifrador;
    }
}
