package securevault.consola;

import securevault.comun.VariablesEntorno;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;

/**
 * Llave privada y certificado del proxy, leídos de proxy.p12 (lo genera scripts/generar-certificados.ps1).
 * La contraseña sale de SV_PROXY_KEYSTORE_CONTRASENA, se usa como char[] y se borra al terminar de leer.
 */
public final class AlmacenLlavesProxy {

    private static final String VARIABLE_CONTRASENA = "SV_PROXY_KEYSTORE_CONTRASENA";
    private static final String TIPO_ALMACEN = "PKCS12";
    private static final String ALIAS_PROXY = "sv-proxy";
    private static final char CARACTER_NULO = '\0';
    private static final String NO_SE_PUDO_LEER =
            "No se pudo leer el keystore del proxy (ruta o contraseña incorrecta)";
    private static final String SIN_LLAVE_DEL_PROXY = "El keystore no tiene la llave privada con alias " + ALIAS_PROXY;

    private final PrivateKey llavePrivada;
    private final X509Certificate certificado;

    private AlmacenLlavesProxy(PrivateKey llavePrivada, X509Certificate certificado) {
        this.llavePrivada = llavePrivada;
        this.certificado = certificado;
    }

    public static AlmacenLlavesProxy cargar(String rutaKeystore) {
        char[] contrasena = VariablesEntorno.requerida(VARIABLE_CONTRASENA).toCharArray();
        try (InputStream entrada = new FileInputStream(rutaKeystore)) {
            KeyStore almacen = KeyStore.getInstance(TIPO_ALMACEN);
            almacen.load(entrada, contrasena);
            return new AlmacenLlavesProxy(leerLlavePrivada(almacen, contrasena),
                    (X509Certificate) almacen.getCertificate(ALIAS_PROXY));
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException(NO_SE_PUDO_LEER, e);
        } finally {
            Arrays.fill(contrasena, CARACTER_NULO);
        }
    }

    public PrivateKey llavePrivada() {
        return llavePrivada;
    }

    public X509Certificate certificado() {
        return certificado;
    }

    private static PrivateKey leerLlavePrivada(KeyStore almacen, char[] contrasena) throws GeneralSecurityException {
        if (!almacen.isKeyEntry(ALIAS_PROXY)) {
            throw new IllegalStateException(SIN_LLAVE_DEL_PROXY);
        }
        return (PrivateKey) almacen.getKey(ALIAS_PROXY, contrasena);
    }
}
