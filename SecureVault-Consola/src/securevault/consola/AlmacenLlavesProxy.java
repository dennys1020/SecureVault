package securevault.consola;

import java.io.IOException;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.util.Arrays;

import javax.net.ssl.SSLServerSocketFactory;

import securevault.comun.AlmacenPkcs12Comun;
import securevault.comun.CanalTlsComun;
import securevault.comun.VariablesEntornoComun;

public final class AlmacenLlavesProxy {

    private static final String VARIABLE_CONTRASENA = "SV_PROXY_KEYSTORE_CONTRASENA";
    private static final String ALIAS_PROXY = "sv-proxy";
    private static final char CARACTER_NULO = '\0';
    private static final String ALMACEN_ILEGIBLE =
            "No se pudo leer el keystore del proxy (ruta o contraseña incorrecta)";
    private static final String LLAVE_PROXY_FALTANTE = "El keystore no tiene la llave privada con alias " + ALIAS_PROXY;

    private final PrivateKey llavePrivada;
    private final SSLServerSocketFactory fabricaSocketsTls;

    private AlmacenLlavesProxy(PrivateKey llavePrivada, SSLServerSocketFactory fabricaSocketsTls) {
        this.llavePrivada = llavePrivada;
        this.fabricaSocketsTls = fabricaSocketsTls;
    }

    public static AlmacenLlavesProxy cargar(String rutaAlmacen) {
        char[] contrasena = VariablesEntornoComun.getRequerida(VARIABLE_CONTRASENA).toCharArray();
        try {
            KeyStore almacen = AlmacenPkcs12Comun.cargarAlmacen(Paths.get(rutaAlmacen), contrasena);
            return new AlmacenLlavesProxy(leerLlavePrivada(almacen, contrasena),
                    CanalTlsComun.crearFabricaServidor(almacen, contrasena));
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException(ALMACEN_ILEGIBLE, e);
        } finally {
            Arrays.fill(contrasena, CARACTER_NULO);
        }
    }

    public PrivateKey getLlavePrivada() {
        return llavePrivada;
    }

    public SSLServerSocketFactory getFabricaSocketsTls() {
        return fabricaSocketsTls;
    }

    private static PrivateKey leerLlavePrivada(KeyStore almacen, char[] contrasena) throws GeneralSecurityException {
        if (!almacen.isKeyEntry(ALIAS_PROXY)) {
            throw new IllegalStateException(LLAVE_PROXY_FALTANTE);
        }
        return (PrivateKey) almacen.getKey(ALIAS_PROXY, contrasena);
    }
}
