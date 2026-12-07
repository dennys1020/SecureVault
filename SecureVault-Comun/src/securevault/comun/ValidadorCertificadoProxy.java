package securevault.comun;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

/**
 * Lado del cliente: valida el certificado que presenta el proxy en el saludo CERT1 contra el certificado de la
 * CA de SecureVault (ca.cer, incluido en el cliente y distribuido fuera de banda). Si cualquier paso falla lanza
 * ExcepcionSeguridad y el cliente no debe enviar ninguna petición por esa conexión.
 */
public final class ValidadorCertificadoProxy {

    public static final String NOMBRE_PROXY = "CN=securevault-proxy";

    private static final String TIPO_CERTIFICADO = "X.509";
    private static final int INDICE_USO_KEY_ENCIPHERMENT = 2;
    private static final String IDENTIDAD_NO_VERIFICADA = "No se pudo verificar la identidad del servidor";
    private static final String CERTIFICADO_ILEGIBLE = "el certificado no es un X.509 válido";
    private static final String CERTIFICADO_NO_VIGENTE = "el certificado del proxy o de la CA no está vigente";
    private static final String FIRMA_NO_ES_DE_LA_CA = "el certificado no fue firmado por la CA de SecureVault";
    private static final String NOMBRE_INCORRECTO = "el certificado no pertenece a " + NOMBRE_PROXY;
    private static final String USO_NO_PERMITIDO = "el certificado no permite keyEncipherment";

    private final X509Certificate certificadoCa;

    public ValidadorCertificadoProxy(X509Certificate certificadoCa) {
        this.certificadoCa = certificadoCa;
    }

    /** Lee un certificado X.509 en DER o PEM (por ejemplo, el archivo ca.cer). */
    public static X509Certificate leerCertificado(InputStream entrada) {
        try {
            return (X509Certificate) CertificateFactory.getInstance(TIPO_CERTIFICADO).generateCertificate(entrada);
        } catch (CertificateException | ClassCastException e) {
            throw rechazo(CERTIFICADO_ILEGIBLE);
        }
    }

    /** Vigencia, firma de la CA, nombre y uso de llave; si todo es correcto devuelve la llave pública del proxy. */
    public PublicKey validar(byte[] certificadoProxyDer) {
        X509Certificate certificadoProxy = leerCertificado(new ByteArrayInputStream(certificadoProxyDer));
        verificarVigencia(certificadoProxy);
        verificarFirmaDeLaCa(certificadoProxy);
        verificarNombre(certificadoProxy);
        verificarUsoDeLlave(certificadoProxy);
        return certificadoProxy.getPublicKey();
    }

    private void verificarVigencia(X509Certificate certificadoProxy) {
        try {
            certificadoProxy.checkValidity();
            certificadoCa.checkValidity();
        } catch (CertificateException e) {
            throw rechazo(CERTIFICADO_NO_VIGENTE);
        }
    }

    private void verificarFirmaDeLaCa(X509Certificate certificadoProxy) {
        try {
            certificadoProxy.verify(certificadoCa.getPublicKey());
        } catch (GeneralSecurityException e) {
            throw rechazo(FIRMA_NO_ES_DE_LA_CA);
        }
    }

    private static void verificarNombre(X509Certificate certificadoProxy) {
        if (!NOMBRE_PROXY.equals(certificadoProxy.getSubjectX500Principal().getName())) {
            throw rechazo(NOMBRE_INCORRECTO);
        }
    }

    private static void verificarUsoDeLlave(X509Certificate certificadoProxy) {
        boolean[] usos = certificadoProxy.getKeyUsage();
        boolean permiteCifrarLlaves = usos != null && usos.length > INDICE_USO_KEY_ENCIPHERMENT
                && usos[INDICE_USO_KEY_ENCIPHERMENT];
        if (!permiteCifrarLlaves) {
            throw rechazo(USO_NO_PERMITIDO);
        }
    }

    private static ExcepcionSeguridad rechazo(String detalleInterno) {
        return new ExcepcionSeguridad(IDENTIDAD_NO_VERIFICADA, detalleInterno);
    }
}
