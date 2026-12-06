package securevault.core.herramientas;

import securevault.core.datos.BitacoraSeguridad;
import securevault.core.dominio.Beneficiario;
import securevault.core.dominio.Descripcion;
import securevault.core.dominio.ExcepcionValidacion;
import securevault.core.dominio.MarcaTiempo;
import securevault.core.dominio.Monto;
import securevault.core.dominio.NombreUsuario;
import securevault.core.dominio.Rol;
import securevault.core.dominio.SecretoDeUnSoloUso;
import securevault.core.red.CanalSeguroProxy;
import securevault.core.red.Mensaje;
import securevault.core.seguridad.CifradoEnReposo;
import securevault.core.seguridad.Cripto;
import securevault.core.seguridad.DatosFirmados;
import securevault.core.seguridad.ExcepcionSeguridad;
import securevault.core.seguridad.HashSecreto;
import securevault.core.seguridad.ReclamosToken;
import securevault.core.seguridad.TokenAcceso;
import securevault.core.seguridad.VerificadorFirmas;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;

/** Pruebas de los controles que no necesitan MySQL. Uso: java -cp out securevault.core.herramientas.PruebasSinBaseDeDatos */
public final class PruebasSinBaseDeDatos {

    private static int fallidas;

    private PruebasSinBaseDeDatos() {
    }

    public static void main(String[] argumentos) throws Exception {
        long ahora = System.currentTimeMillis();

        // Canal Proxy -> Servidor
        byte[] psk = Cripto.aleatorio(32);
        CanalSeguroProxy proxy = new CanalSeguroProxy("proxy-01", psk);
        CanalSeguroProxy servidor = new CanalSeguroProxy("proxy-01", psk);
        byte[] trama = proxy.sellar(new Mensaje().poner("accion", "LOGIN").poner("usuario", "operador1"), ahora);
        comprobar("operador1".equals(servidor.abrir(trama, ahora).texto("usuario")), "trama válida se abre");
        comprobar(lanzaSeguridad(() -> servidor.abrir(trama, ahora)), "trama repetida (replay) se rechaza");
        byte[] alterada = proxy.sellar(new Mensaje().poner("accion", "LOGIN"), ahora);
        alterada[alterada.length - 5] ^= 0x01;
        comprobar(lanzaSeguridad(() -> servidor.abrir(alterada, ahora)), "trama con un bit alterado se rechaza");
        byte[] vieja = proxy.sellar(new Mensaje().poner("accion", "LOGIN"), ahora - 60000);
        comprobar(lanzaSeguridad(() -> servidor.abrir(vieja, ahora)), "trama fuera de la ventana de tiempo se rechaza");
        CanalSeguroProxy intruso = new CanalSeguroProxy("proxy-01", Cripto.aleatorio(32));
        byte[] ajena = intruso.sellar(new Mensaje().poner("accion", "LOGIN"), ahora);
        comprobar(lanzaSeguridad(() -> servidor.abrir(ajena, ahora)), "trama firmada con otra PSK se rechaza");
        comprobar(!new String(trama, "US-ASCII").contains("operador1"), "el usuario no viaja en claro");

        // Token
        TokenAcceso tokens = new TokenAcceso(Cripto.aleatorio(32));
        ReclamosToken emitido = tokens.emitir(7, new NombreUsuario("operador1"), Rol.OPERADOR, ahora);
        comprobar(tokens.verificar(emitido.token(), ahora).idUsuario() == 7, "token válido se acepta");
        comprobar(lanzaSeguridad(() -> tokens.verificar(alterarCarga(emitido.token()), ahora)),
                "token con un bit alterado en el payload se rechaza");
        String[] partes = emitido.token().split("\\.");
        String conAlgNone = Cripto.b64Url(Cripto.utf8("{\"alg\":\"none\",\"typ\":\"SVT\"}")) + "." + partes[1] + ".";
        comprobar(lanzaSeguridad(() -> tokens.verificar(conAlgNone, ahora)), "token con alg none se rechaza");
        comprobar(lanzaSeguridad(() -> tokens.verificar(emitido.token(), ahora + 16 * 60 * 1000L)),
                "token expirado se rechaza");

        // Firmas
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        KeyPair par = generador.generateKeyPair();
        MarcaTiempo marca = MarcaTiempo.reciente(Long.toString(ahora), ahora);
        byte[] datos = DatosFirmados.deOrden(new NombreUsuario("operador1"), new Monto("1500"),
                new Beneficiario("Proveedora del Golfo SA"), new Descripcion("Pago de factura 001"),
                Cripto.sha256Hex(Cripto.utf8("pdf")), marca);
        Signature firmador = Signature.getInstance("SHA256withRSA");
        firmador.initSign(par.getPrivate());
        firmador.update(datos);
        byte[] firma = firmador.sign();
        comprobar(VerificadorFirmas.verificar(par.getPublic(), datos, firma), "firma válida se acepta");
        byte[] otrosDatos = DatosFirmados.deOrden(new NombreUsuario("operador1"), new Monto("1501"),
                new Beneficiario("Proveedora del Golfo SA"), new Descripcion("Pago de factura 001"),
                Cripto.sha256Hex(Cripto.utf8("pdf")), marca);
        comprobar(!VerificadorFirmas.verificar(par.getPublic(), otrosDatos, firma), "monto cambiado invalida la firma");
        firma[10] ^= 0x01;
        comprobar(!VerificadorFirmas.verificar(par.getPublic(), datos, firma), "firma con un bit alterado se rechaza");

        // Cifrado en reposo
        CifradoEnReposo cifrado = new CifradoEnReposo(Cripto.aleatorio(32));
        String guardado = cifrado.cifrarTexto("beneficiario", "Proveedora del Golfo SA");
        comprobar("Proveedora del Golfo SA".equals(cifrado.descifrarTexto("beneficiario", guardado)), "cifrado en reposo ida y vuelta");
        comprobar(lanzaSeguridad(() -> cifrado.descifrarTexto("descripcion", guardado)), "valor movido a otra columna no se descifra");

        // Hash de contraseñas y Read-Once
        String hash = HashSecreto.generar("SecureVault#2026".toCharArray());
        comprobar(HashSecreto.verificar("SecureVault#2026".toCharArray(), hash), "contraseña correcta");
        comprobar(!HashSecreto.verificar("SecureVault#2027".toCharArray(), hash), "contraseña incorrecta");
        char[] pin = "246810".toCharArray();
        try (SecretoDeUnSoloUso secreto = SecretoDeUnSoloUso.pin(pin)) {
            secreto.leer();
            comprobar(lanza(secreto::leer), "un secreto solo se lee una vez");
        }
        comprobar(pin[0] == '\0' && pin[5] == '\0', "el PIN queda en ceros al cerrar");

        // Primitivas de dominio
        comprobar(lanzaValidacion(() -> new Monto("-5")), "monto negativo se rechaza");
        comprobar(lanzaValidacion(() -> new Monto("10000000.01")), "monto mayor al tope se rechaza");
        comprobar(lanzaValidacion(() -> new NombreUsuario("admin' OR '1'='1")), "inyección SQL en usuario se rechaza");
        comprobar(lanzaValidacion(() -> new Descripcion("hola|SV-ORDEN")), "'|' en descripción se rechaza");
        comprobar("1500.00".equals(new Monto("1500").canonico()), "monto canónico con 2 decimales");

        // Cadena de bitácora
        String h1 = BitacoraSeguridad.calcularHash(BitacoraSeguridad.HASH_GENESIS, "2026-12-05 10:00:00.000", 1L,
                "operador1", "LOGIN", "EXITO", "sesión", "127.0.0.1");
        String h1Alterado = BitacoraSeguridad.calcularHash(BitacoraSeguridad.HASH_GENESIS, "2026-12-05 10:00:00.000", 1L,
                "operador1", "LOGIN", "EXITO", "sesión.", "127.0.0.1");
        comprobar(!h1.equals(h1Alterado), "cambiar un carácter del detalle cambia el SHA-256");

        System.out.println(fallidas == 0 ? "TODAS LAS PRUEBAS PASARON" : fallidas + " PRUEBAS FALLARON");
        System.exit(fallidas == 0 ? 0 : 1);
    }

    static String alterarCarga(String token) {
        String[] partes = token.split("\\.");
        byte[] carga = Base64.getUrlDecoder().decode(partes[1]);
        carga[12] ^= 0x01;
        return partes[0] + "." + Cripto.b64Url(carga) + "." + partes[2];
    }

    private static void comprobar(boolean condicion, String nombre) {
        System.out.println((condicion ? "[OK]    " : "[FALLA] ") + nombre);
        if (!condicion) {
            fallidas++;
        }
    }

    private interface Accion {
        void ejecutar() throws Exception;
    }

    private static boolean lanzaSeguridad(Accion accion) {
        try {
            accion.ejecutar();
            return false;
        } catch (ExcepcionSeguridad e) {
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean lanzaValidacion(Accion accion) {
        try {
            accion.ejecutar();
            return false;
        } catch (ExcepcionValidacion e) {
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean lanza(Accion accion) {
        try {
            accion.ejecutar();
            return false;
        } catch (Exception e) {
            return true;
        }
    }
}
