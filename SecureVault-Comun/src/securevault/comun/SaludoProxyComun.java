package securevault.comun;

import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;

public final class SaludoProxyComun {

    private static final String VERSION_SALUDO = "CERT1";
    private static final int CANTIDAD_CAMPOS_SALUDO = 2;
    private static final int INDICE_CERTIFICADO = 1;
    private static final String CERTIFICADO_NO_CODIFICABLE = "No se pudo codificar el certificado del proxy";

    private SaludoProxyComun() {
    }

    public static byte[] crear(X509Certificate certificadoProxy) {
        try {
            return FormatoTramaComun.unirComoBytes(VERSION_SALUDO,
                    CriptoComun.aBase64(certificadoProxy.getEncoded()));
        } catch (CertificateEncodingException e) {
            throw new IllegalStateException(CERTIFICADO_NO_CODIFICABLE, e);
        }
    }

    public static byte[] leerCertificado(byte[] tramaSaludo) {
        String[] campos = FormatoTramaComun.dividir(tramaSaludo, CANTIDAD_CAMPOS_SALUDO, VERSION_SALUDO);
        return CriptoComun.desdeBase64(campos[INDICE_CERTIFICADO]);
    }
}
