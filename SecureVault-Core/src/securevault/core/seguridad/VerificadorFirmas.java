package securevault.core.seguridad;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;

/** Verificación de firmas digitales SHA256withRSA (no repudio). */
public final class VerificadorFirmas {

    public static final String ALGORITMO = "SHA256withRSA";

    private VerificadorFirmas() {
    }

    public static boolean verificar(PublicKey llave, byte[] datos, byte[] firma) {
        try {
            Signature verificador = Signature.getInstance(ALGORITMO);
            verificador.initVerify(llave);
            verificador.update(datos);
            return verificador.verify(firma);
        } catch (SignatureException e) {
            return false;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("No se pudo verificar la firma", e);
        }
    }
}
