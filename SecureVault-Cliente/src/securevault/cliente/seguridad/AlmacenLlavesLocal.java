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

public final class AlmacenLlavesLocal {
    private static final String TIPO_KEYSTORE = "PKCS12";
    private static final String ALGORITMO_FIRMA = "SHA256withRSA";

    private AlmacenLlavesLocal() {
    }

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
            Key llave = almacen.getKey(alias, contrasena);
            if (!(llave instanceof PrivateKey)
                    || !"RSA".equalsIgnoreCase(llave.getAlgorithm())) {
                throw new GeneralSecurityException(
                        "El alias debe contener una llave privada RSA.");
            }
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
