package securevault.cliente.seguridad;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;

import securevault.cliente.dominio.CredencialesAlmacen;
import securevault.comun.AlmacenPkcs12Comun;
import securevault.comun.FirmaRsaComun;

public final class AlmacenLlavesLocalServicio {

    private static final String ALGORITMO_RSA = "RSA";
    private static final int BITS_LLAVE_RSA = 3072;
    private static final int LONGITUD_VACIA = 0;
    private static final String DATOS_FALTANTES_FIRMA = "Faltan datos para firmar la orden.";
    private static final String DATOS_FALTANTES_CERTIFICADO = "Faltan datos para leer el certificado.";
    private static final String SIN_LLAVE_PRIVADA_RSA = "El alias debe contener una llave privada RSA.";
    private static final String SIN_CERTIFICADO_X509 = "No existe un certificado X.509 para el alias.";
    private static final String DATOS_FALTANTES_GENERACION = "Faltan datos para generar el almacén.";

    private AlmacenLlavesLocalServicio() {
    }

    public static byte[] firmar(CredencialesAlmacen credenciales, byte[] datos)
            throws IOException, GeneralSecurityException {
        try {
            boolean hayDatos = datos != null && datos.length > LONGITUD_VACIA;
            if (!estanCompletas(credenciales) || !hayDatos) {
                throw new IllegalArgumentException(DATOS_FALTANTES_FIRMA);
            }
            KeyStore almacen = cargar(credenciales);
            return FirmaRsaComun.firmar(leerLlavePrivada(almacen, credenciales), datos);
        } finally {
            credenciales.borrarContrasena();
        }
    }

    public static PublicKey obtenerLlavePublica(CredencialesAlmacen credenciales)
            throws IOException, GeneralSecurityException {
        try {
            if (!estanCompletas(credenciales)) {
                throw new IllegalArgumentException(DATOS_FALTANTES_CERTIFICADO);
            }
            KeyStore almacen = cargar(credenciales);
            leerLlavePrivada(almacen, credenciales);
            Certificate certificado = almacen.getCertificate(credenciales.getAlias());
            if (!(certificado instanceof X509Certificate)) {
                throw new GeneralSecurityException(SIN_CERTIFICADO_X509);
            }
            return certificado.getPublicKey();
        } finally {
            credenciales.borrarContrasena();
        }
    }

    /**
     * Genera un par RSA y lo guarda en un PKCS12 nuevo con un certificado autofirmado.
     * No borra la contraseña: quien llama la usa después para registrar la llave pública.
     */
    public static void generarAlmacen(CredencialesAlmacen credenciales, String nombreComun)
            throws IOException, GeneralSecurityException {
        if (!estanCompletas(credenciales)) {
            throw new IllegalArgumentException(DATOS_FALTANTES_GENERACION);
        }
        KeyPairGenerator generador = KeyPairGenerator.getInstance(ALGORITMO_RSA);
        generador.initialize(BITS_LLAVE_RSA, new SecureRandom());
        KeyPair parLlaves = generador.generateKeyPair();
        X509Certificate certificado = CertificadoAutofirmado.crear(parLlaves, nombreComun);
        KeyStore almacen = AlmacenPkcs12Comun.crearAlmacenVacio();
        almacen.setKeyEntry(credenciales.getAlias(), parLlaves.getPrivate(), credenciales.getContrasena(),
                new Certificate[] {certificado});
        AlmacenPkcs12Comun.guardarAlmacenNuevo(almacen, credenciales.getRutaAlmacen(), credenciales.getContrasena());
    }

    private static boolean estanCompletas(CredencialesAlmacen credenciales) {
        boolean tieneRuta = credenciales.getRutaAlmacen() != null;
        boolean tieneAlias = credenciales.getAlias() != null;
        return tieneRuta && tieneAlias && credenciales.getContrasena() != null;
    }

    private static KeyStore cargar(CredencialesAlmacen credenciales) throws IOException, GeneralSecurityException {
        return AlmacenPkcs12Comun.cargarAlmacen(credenciales.getRutaAlmacen(), credenciales.getContrasena());
    }

    private static PrivateKey leerLlavePrivada(KeyStore almacen, CredencialesAlmacen credenciales)
            throws GeneralSecurityException {
        Key llave = almacen.getKey(credenciales.getAlias(), credenciales.getContrasena());
        boolean esLlavePrivada = llave instanceof PrivateKey;
        if (!esLlavePrivada || !ALGORITMO_RSA.equalsIgnoreCase(llave.getAlgorithm())) {
            throw new GeneralSecurityException(SIN_LLAVE_PRIVADA_RSA);
        }
        return (PrivateKey) llave;
    }
}
