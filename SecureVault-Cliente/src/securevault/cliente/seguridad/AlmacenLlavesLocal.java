package securevault.cliente.seguridad;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;

import securevault.comun.AlmacenPkcs12;
import securevault.comun.FirmaRsa;

public final class AlmacenLlavesLocal {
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
            KeyStore almacen = AlmacenPkcs12.cargar(rutaKeystore, contrasena);
            Key llave = almacen.getKey(alias, contrasena);
            if (!(llave instanceof PrivateKey)) {
                throw new GeneralSecurityException("El alias no contiene una llave privada.");
            }

            Certificate certificado = almacen.getCertificate(alias);
            if (certificado == null || !(certificado.getPublicKey().getAlgorithm().equalsIgnoreCase("RSA"))) {
                throw new GeneralSecurityException("El alias no tiene certificado RSA asociado.");
            }

            return FirmaRsa.firmar((PrivateKey) llave, ordenCanonica);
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
            KeyStore almacen = AlmacenPkcs12.cargar(rutaKeystore, contrasena);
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
}
