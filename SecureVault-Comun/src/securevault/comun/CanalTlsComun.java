package securevault.comun;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

/**
 * Canal TLS entre el cliente y el proxy. El proxy presenta su certificado desde su keystore PKCS12 y el cliente
 * solo confía en la CA de SecureVault (ca.cer), igual que un navegador confía en su lista de CA.
 */
public final class CanalTlsComun {

    public static final String PROTOCOLO = "TLSv1.2";

    private static final String[] PROTOCOLOS_PERMITIDOS = {PROTOCOLO};
    private static final String TIPO_ALMACEN_CONFIANZA = "PKCS12";
    private static final String ALIAS_CA = "sv-ca";
    private static final int INDICE_CERTIFICADO_SERVIDOR = 0;
    private static final KeyManager[] SIN_LLAVES_PROPIAS = new KeyManager[0];
    private static final TrustManager[] SIN_CONFIANZA_EXTRA = new TrustManager[0];
    private static final String CONTEXTO_NO_DISPONIBLE = "No se pudo preparar el contexto TLS";
    private static final String NEGOCIACION_RECHAZADA =
            "la negociación TLS falló: el certificado del proxy no es de confianza";

    private CanalTlsComun() {
    }

    public static SSLServerSocketFactory crearFabricaServidor(KeyStore almacenLlaves, char[] contrasena) {
        try {
            KeyManagerFactory fabricaLlaves = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            fabricaLlaves.init(almacenLlaves, contrasena);
            return crearContexto(fabricaLlaves.getKeyManagers(), SIN_CONFIANZA_EXTRA).getServerSocketFactory();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(CONTEXTO_NO_DISPONIBLE, e);
        }
    }

    public static SSLSocketFactory crearFabricaCliente(X509Certificate certificadoCa) {
        try {
            KeyStore almacenConfianza = KeyStore.getInstance(TIPO_ALMACEN_CONFIANZA);
            almacenConfianza.load(null, null);
            almacenConfianza.setCertificateEntry(ALIAS_CA, certificadoCa);
            TrustManagerFactory fabricaConfianza =
                    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            fabricaConfianza.init(almacenConfianza);
            return crearContexto(SIN_LLAVES_PROPIAS, fabricaConfianza.getTrustManagers()).getSocketFactory();
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException(CONTEXTO_NO_DISPONIBLE, e);
        }
    }

    public static void restringirProtocolos(SSLServerSocket socketServidor) {
        socketServidor.setEnabledProtocols(PROTOCOLOS_PERMITIDOS.clone());
    }

    /** Hace el handshake TLS y regresa la llave pública del proxy ya validada contra la CA de SecureVault. */
    public static PublicKey negociarConProxy(SSLSocket socket, X509Certificate certificadoCa) throws IOException {
        socket.setEnabledProtocols(PROTOCOLOS_PERMITIDOS.clone());
        Certificate certificadoServidor;
        try {
            socket.startHandshake();
            certificadoServidor = socket.getSession().getPeerCertificates()[INDICE_CERTIFICADO_SERVIDOR];
        } catch (SSLHandshakeException e) {
            if (e.getCause() instanceof CertificateException) {
                throw rechazarIdentidad();
            }
            throw e;
        } catch (SSLPeerUnverifiedException e) {
            throw rechazarIdentidad();
        }
        return new CertificadoProxyValidador(certificadoCa).validar(certificadoServidor);
    }

    private static ViolacionSeguridadExcepcion rechazarIdentidad() {
        return new ViolacionSeguridadExcepcion(CertificadoProxyValidador.IDENTIDAD_NO_VERIFICADA, NEGOCIACION_RECHAZADA);
    }

    private static SSLContext crearContexto(KeyManager[] llaves, TrustManager[] confianza)
            throws GeneralSecurityException {
        SSLContext contexto = SSLContext.getInstance(PROTOCOLO);
        contexto.init(llaves, confianza, new SecureRandom());
        return contexto;
    }
}
