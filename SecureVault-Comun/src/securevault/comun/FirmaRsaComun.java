package securevault.comun;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;

public final class FirmaRsaComun {

    public static final String ALGORITMO = "SHA256withRSA";

    private static final String VERIFICACION_FALLO = "No se pudo verificar la firma";

    private FirmaRsaComun() {
    }

    public static byte[] firmar(PrivateKey llavePrivada, byte[] datos) throws GeneralSecurityException {
        Signature firma = Signature.getInstance(ALGORITMO);
        firma.initSign(llavePrivada);
        firma.update(datos);
        return firma.sign();
    }

    public static boolean verificar(PublicKey llavePublica, byte[] datos, byte[] firma) {
        try {
            Signature verificador = Signature.getInstance(ALGORITMO);
            verificador.initVerify(llavePublica);
            verificador.update(datos);
            return verificador.verify(firma);
        } catch (SignatureException e) {
            return false;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(VERIFICACION_FALLO, e);
        }
    }
}
