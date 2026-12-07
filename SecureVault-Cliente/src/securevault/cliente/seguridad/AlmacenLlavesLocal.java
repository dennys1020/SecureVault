package securevault.cliente.seguridad;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;

/**
 * Acceso puntual a un keystore PKCS#12 local y firma de órdenes.
 * El llamador entrega un arreglo de contraseña de un solo uso: este método lo limpia.
 * La ruta, el alias y los bytes de la orden no deben contener credenciales.
 */
public final class AlmacenLlavesLocal {
    private static final String TIPO_KEYSTORE = "PKCS12";
    private static final String ALGORITMO_FIRMA = "SHA256withRSA";

    private AlmacenLlavesLocal() { }

    /**
     * Firma los bytes canónicos de una orden con RSA/SHA-256.
     * La contraseña se consume y se sobrescribe tanto si la operación termina bien
     * como si ocurre una excepción. El keystore nunca se copia al repositorio.
     */
    public static byte[] firmarOrden(Path rutaKeystore, char[] contrasena,
                                     String alias, byte[] ordenCanonica)
            throws IOException, GeneralSecurityException {
        if (rutaKeystore == null || contrasena == null || alias == null
                || ordenCanonica == null || ordenCanonica.length == 0) {
            if (contrasena != null) {
                Arrays.fill(contrasena, '\0');
            }
            throw new IllegalArgumentException("Faltan datos para firmar la orden.");
        }

        try {
            KeyStore almacen = cargar(rutaKeystore, contrasena);
            Key llave = almacen.getKey(alias, contrasena);
            if (!(llave instanceof PrivateKey)) {
                throw new GeneralSecurityException("El alias no contiene una llave privada.");
            }

            Certificate certificado = almacen.getCertificate(alias);
            if (certificado == null || !(certificado.getPublicKey().getAlgorithm().equalsIgnoreCase("RSA"))) {
                throw new GeneralSecurityException("El alias no tiene certificado RSA asociado.");
            }

            Signature firmador = Signature.getInstance(ALGORITMO_FIRMA);
            firmador.initSign((PrivateKey) llave);
            firmador.update(ordenCanonica);
            return firmador.sign();
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }

    /** Lee el certificado público asociado al alias; consume y limpia la contraseña. */
    public static X509Certificate obtenerCertificado(Path rutaKeystore,
                                                       char[] contrasena,
                                                       String alias)
            throws IOException, GeneralSecurityException {
        if (rutaKeystore == null || contrasena == null || alias == null) {
            if (contrasena != null) {
                Arrays.fill(contrasena, '\0');
            }
            throw new IllegalArgumentException("Faltan datos para leer el certificado.");
        }
        try {
            KeyStore almacen = cargar(rutaKeystore, contrasena);
            Certificate certificado = almacen.getCertificate(alias);
            if (!(certificado instanceof X509Certificate)) {
                throw new GeneralSecurityException("No existe un certificado X.509 para el alias.");
            }
            return (X509Certificate) certificado;
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }

    private static KeyStore cargar(Path rutaKeystore, char[] contrasena)
            throws IOException, GeneralSecurityException {
        KeyStore almacen = KeyStore.getInstance(TIPO_KEYSTORE);
        try (InputStream entrada = Files.newInputStream(rutaKeystore)) {
            almacen.load(entrada, contrasena);
        }
        return almacen;
    }
}
