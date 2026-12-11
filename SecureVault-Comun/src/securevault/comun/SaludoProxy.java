package securevault.comun;

import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;

public final class SaludoProxy {

    private static final String VERSION_SALUDO = "CERT1";
    private static final int CAMPOS_SALUDO = 2;
    private static final int INDICE_CERTIFICADO = 1;
    private static final String CERTIFICADO_NO_CODIFICABLE = "No se pudo codificar el certificado del proxy";

    private SaludoProxy() {
    }

    public static byte[] crear(X509Certificate certificadoProxy) {
        try {
            return FormatoTrama.unirEnBytes(VERSION_SALUDO, Cripto.b64(certificadoProxy.getEncoded()));
        } catch (CertificateEncodingException e) {
            throw new IllegalStateException(CERTIFICADO_NO_CODIFICABLE, e);
        }
    }

    public static byte[] leerCertificado(byte[] lineaSaludo) {
        String[] partes = FormatoTrama.separar(lineaSaludo, CAMPOS_SALUDO, VERSION_SALUDO);
        return Cripto.desdeB64(partes[INDICE_CERTIFICADO]);
    }
}
