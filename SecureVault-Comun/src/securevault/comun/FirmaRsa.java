package securevault.comun;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;

public final class FirmaRsa {

    public static final String ALGORITMO = "SHA256withRSA";

    private FirmaRsa() {
    }

    public static byte[] firmar(PrivateKey llave, byte[] datos)
            throws GeneralSecurityException {
        Signature firma = Signature.getInstance(ALGORITMO);
        firma.initSign(llave);
        firma.update(datos);
        return firma.sign();
    }

    public static boolean verificar(PublicKey llave, byte[] datos,
                                     byte[] firma) {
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
