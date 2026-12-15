package securevault.cliente.seguridad;

import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;

import com.sun.jna.Platform;
import com.sun.jna.platform.win32.Crypt32Util;
import com.sun.jna.platform.win32.Win32Exception;
import com.sun.jna.platform.win32.WinCrypt;

import securevault.comun.AlmacenPkcs12Comun;
import securevault.comun.CertificadoProxyValidador;
import securevault.comun.CriptoComun;
import securevault.comun.NombreUsuario;
import securevault.comun.ValidacionExcepcion;

public final class AlmacenLlavesLocalServicio {

    private static final String RSA = "RSA";
    private static final int BITS_RSA = 3072;
    private static final String FIRMA_NO_DISPONIBLE =
            "La firma de esta cuenta no está disponible en este equipo. "
                    + "Contacta al administrador.";

    private AlmacenLlavesLocalServicio() {
    }

    public static synchronized KeyPair obtener(String usuario, String huellaCa,
            boolean puedeGenerar) throws IOException, GeneralSecurityException {
        Path ruta = rutaFirma(usuario, huellaCa);
        try {
            return leer(ruta);
        } catch (NoSuchFileException e) {
            if (!puedeGenerar) {
                throw new ValidacionExcepcion(FIRMA_NO_DISPONIBLE);
            }
        }
        KeyPairGenerator generador = KeyPairGenerator.getInstance(RSA);
        generador.initialize(BITS_RSA);
        KeyPair par = generador.generateKeyPair();
        try {
            guardar(ruta, par.getPrivate());
            return par;
        } catch (FileAlreadyExistsException e) {
            return leer(ruta);
        }
    }

    public static synchronized void importar(String usuario, String huellaCa,
            Path origen, String alias, char[] contrasena)
            throws IOException, GeneralSecurityException {
        try {
            Path destino = rutaFirma(usuario, huellaCa);
            KeyStore almacen = AlmacenPkcs12Comun.cargarAlmacen(
                    origen, contrasena);
            Key llave = almacen.getKey(alias, contrasena);
            if (!(llave instanceof RSAPrivateCrtKey)) {
                throw new GeneralSecurityException(
                        "La clave RSA no es compatible.");
            }
            try {
                guardar(destino, (PrivateKey) llave);
            } catch (FileAlreadyExistsException e) {
                if (!leer(destino).getPrivate().equals(llave)) {
                    throw new GeneralSecurityException(
                            "Ya existe una firma diferente para esta cuenta.");
                }
            }
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }

    public static void main(String[] argumentos)
            throws IOException, GeneralSecurityException {
        Console consola = System.console();
        if (argumentos.length != 4 || consola == null) {
            throw new IllegalArgumentException(
                    "Uso: <usuario> <certificado-ca> <archivo-p12> <alias>");
        }
        char[] contrasena = consola.readPassword(
                "Contraseña del archivo de firma: ");
        if (contrasena == null) {
            return;
        }
        try (InputStream ca = Files.newInputStream(Paths.get(argumentos[1]))) {
            String huella = CriptoComun.sha256Hex(
                    CertificadoProxyValidador.leerCertificado(ca).getEncoded());
            importar(argumentos[0], huella, Paths.get(argumentos[2]),
                    argumentos[3], contrasena);
            consola.printf("Firma disponible para esta cuenta.%n");
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }

    private static Path rutaFirma(String usuario, String huellaCa) {
        if (!Platform.isWindows()) {
            throw new ValidacionExcepcion(
                    "La firma automática requiere un cliente Windows.");
        }
        if (!huellaCa.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Huella de CA inválida.");
        }
        String nombre = new NombreUsuario(usuario).getValor();
        String carpetaUsuario = System.getProperty("user.home");
        return Paths.get(carpetaUsuario, ".securevault", "firma", huellaCa,
                nombre + ".dpapi");
    }

    private static KeyPair leer(Path ruta)
            throws IOException, GeneralSecurityException {
        byte[] protegido = Files.readAllBytes(ruta);
        byte[] privada;
        try {
            privada = Crypt32Util.cryptUnprotectData(protegido, contexto(ruta),
                    WinCrypt.CRYPTPROTECT_UI_FORBIDDEN, null);
        } catch (Win32Exception e) {
            throw new GeneralSecurityException(FIRMA_NO_DISPONIBLE, e);
        }
        try {
            KeyFactory fabrica = KeyFactory.getInstance(RSA);
            PrivateKey llave = fabrica.generatePrivate(
                    new PKCS8EncodedKeySpec(privada));
            if (!(llave instanceof RSAPrivateCrtKey)) {
                throw new GeneralSecurityException(
                        "La clave RSA no es compatible.");
            }
            RSAPrivateCrtKey rsa = (RSAPrivateCrtKey) llave;
            RSAPublicKeySpec publica = new RSAPublicKeySpec(
                    rsa.getModulus(), rsa.getPublicExponent());
            return new KeyPair(fabrica.generatePublic(publica), llave);
        } finally {
            Arrays.fill(privada, (byte) 0);
        }
    }

    private static void guardar(Path ruta, PrivateKey llave)
            throws IOException, GeneralSecurityException {
        byte[] privada = llave.getEncoded();
        byte[] protegido;
        try {
            protegido = Crypt32Util.cryptProtectData(privada, contexto(ruta),
                    WinCrypt.CRYPTPROTECT_UI_FORBIDDEN, "", null);
        } catch (Win32Exception e) {
            throw new GeneralSecurityException(FIRMA_NO_DISPONIBLE, e);
        } finally {
            Arrays.fill(privada, (byte) 0);
        }
        Files.createDirectories(ruta.getParent());
        Path temporal = Files.createTempFile(ruta.getParent(),
                "firma-", ".tmp");
        try {
            Files.write(temporal, protegido);
            Files.move(temporal, ruta);
        } finally {
            Files.deleteIfExists(temporal);
        }
    }

    private static byte[] contexto(Path ruta) {
        String huellaCa = ruta.getParent().getFileName().toString();
        String contexto = huellaCa + "/" + ruta.getFileName();
        return contexto.getBytes(StandardCharsets.US_ASCII);
    }
}
