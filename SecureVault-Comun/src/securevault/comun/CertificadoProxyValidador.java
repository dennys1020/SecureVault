package securevault.comun;

import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

public final class CertificadoProxyValidador {

    public static final String NOMBRE_PROXY = "CN=securevault-proxy";

    static final String IDENTIDAD_NO_VERIFICADA = "No se pudo verificar la identidad del servidor";

    private static final String TIPO_CERTIFICADO = "X.509";
    private static final int INDICE_FIRMA_DIGITAL = 0;
    private static final int INDICE_CIFRADO_LLAVE = 2;
    private static final String CERTIFICADO_ILEGIBLE = "el certificado no es un X.509 válido";
    private static final String CERTIFICADO_EXPIRADO = "el certificado del proxy o de la CA no está vigente";
    private static final String NO_FIRMADO_POR_CA = "el certificado no fue firmado por la CA de SecureVault";
    private static final String NOMBRE_INCORRECTO = "el certificado no pertenece a " + NOMBRE_PROXY;
    private static final String USO_NO_PERMITIDO =
            "el certificado no permite digitalSignature (TLS) y keyEncipherment (RSA-OAEP)";

    private final X509Certificate certificadoCa;

    public CertificadoProxyValidador(X509Certificate certificadoCa) {
        this.certificadoCa = certificadoCa;
    }

    public static X509Certificate leerCertificado(InputStream entrada) {
        try {
            return (X509Certificate) CertificateFactory.getInstance(TIPO_CERTIFICADO).generateCertificate(entrada);
        } catch (CertificateException | ClassCastException e) {
            throw construirRechazo(CERTIFICADO_ILEGIBLE);
        }
    }

    public PublicKey validar(Certificate certificadoRecibido) {
        if (!(certificadoRecibido instanceof X509Certificate)) {
            throw construirRechazo(CERTIFICADO_ILEGIBLE);
        }
        X509Certificate certificadoProxy = (X509Certificate) certificadoRecibido;
        validarVigencia(certificadoProxy);
        validarFirmaCa(certificadoProxy);
        validarNombre(certificadoProxy);
        validarUsoLlave(certificadoProxy);
        return certificadoProxy.getPublicKey();
    }

    private void validarVigencia(X509Certificate certificadoProxy) {
        try {
            certificadoProxy.checkValidity();
            certificadoCa.checkValidity();
        } catch (CertificateException e) {
            throw construirRechazo(CERTIFICADO_EXPIRADO);
        }
    }

    private void validarFirmaCa(X509Certificate certificadoProxy) {
        try {
            certificadoProxy.verify(certificadoCa.getPublicKey());
        } catch (GeneralSecurityException e) {
            throw construirRechazo(NO_FIRMADO_POR_CA);
        }
    }

    private static void validarNombre(X509Certificate certificadoProxy) {
        if (!NOMBRE_PROXY.equals(certificadoProxy.getSubjectX500Principal().getName())) {
            throw construirRechazo(NOMBRE_INCORRECTO);
        }
    }

    private static void validarUsoLlave(X509Certificate certificadoProxy) {
        boolean[] usosLlave = certificadoProxy.getKeyUsage();
        boolean tieneUsosSuficientes = usosLlave != null && usosLlave.length > INDICE_CIFRADO_LLAVE;
        boolean permiteTlsYCifrado = tieneUsosSuficientes && usosLlave[INDICE_FIRMA_DIGITAL]
                && usosLlave[INDICE_CIFRADO_LLAVE];
        if (!permiteTlsYCifrado) {
            throw construirRechazo(USO_NO_PERMITIDO);
        }
    }

    private static ViolacionSeguridadExcepcion construirRechazo(String detalleInterno) {
        return new ViolacionSeguridadExcepcion(IDENTIDAD_NO_VERIFICADA, detalleInterno);
    }
}
