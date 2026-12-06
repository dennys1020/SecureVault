package securevault.core.herramientas;

import securevault.core.dominio.Beneficiario;
import securevault.core.dominio.Decision;
import securevault.core.dominio.Descripcion;
import securevault.core.dominio.IdOrden;
import securevault.core.dominio.MarcaTiempo;
import securevault.core.dominio.Monto;
import securevault.core.dominio.NombreUsuario;
import securevault.core.red.CanalSeguroProxy;
import securevault.core.red.Mensaje;
import securevault.core.seguridad.Cripto;
import securevault.core.seguridad.DatosFirmados;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

/**
 * Hace de Proxy + Cliente para probar el servidor sin la parte de A y B, y sirve de referencia de los formatos.
 * Usa SV_PSK y SV_ACCESS_KEY_ID del entorno. Guarda llaves de prueba en ./llaves-prueba.
 *
 *   java -cp out securevault.core.herramientas.ClienteDePrueba escenario | token-alterado | firma-alterada | hmac-alterado | auditar
 */
public final class ClienteDePrueba {

    private static final String CONTRASENA = "SecureVault#2026";
    private static final String PIN = "246810";

    private final String host;
    private final int puerto;
    private final CanalSeguroProxy canal;

    private ClienteDePrueba(String host, int puerto, CanalSeguroProxy canal) {
        this.host = host;
        this.puerto = puerto;
        this.canal = canal;
    }

    public static void main(String[] argumentos) throws Exception {
        String host = System.getenv("SV_HOST") == null ? "127.0.0.1" : System.getenv("SV_HOST");
        int puerto = System.getenv("SV_PUERTO") == null ? 9443 : Integer.parseInt(System.getenv("SV_PUERTO"));
        ClienteDePrueba cliente = new ClienteDePrueba(host, puerto, new CanalSeguroProxy(
                System.getenv("SV_ACCESS_KEY_ID"), Base64.getDecoder().decode(System.getenv("SV_PSK"))));
        String prueba = argumentos.length == 0 ? "escenario" : argumentos[0];
        switch (prueba) {
            case "escenario": cliente.escenario(); break;
            case "token-alterado": cliente.tokenAlterado(); break;
            case "firma-alterada": cliente.firmaAlterada(); break;
            case "hmac-alterado": cliente.hmacAlterado(); break;
            case "auditar": cliente.auditar(); break;
            default: System.out.println("Prueba desconocida: " + prueba);
        }
    }

    private void escenario() throws Exception {
        String tokenOperador = login("operador1");
        PrivateKey llaveOperador = asegurarLlave("operador1", tokenOperador);
        String idOrden = crearOrden(tokenOperador, llaveOperador, "1500.00", "1500.00");
        System.out.println("Orden creada: " + idOrden);

        String tokenAutorizador = login("autorizador1");
        PrivateKey llaveAutorizador = asegurarLlave("autorizador1", tokenAutorizador);
        imprimir("Pendientes", enviar(peticion("LISTAR_PENDIENTES", tokenAutorizador)));
        Mensaje orden = enviar(peticion("OBTENER_ORDEN", tokenAutorizador).poner("idOrden", idOrden));
        System.out.println("Firma del solicitante según el servidor: " + orden.texto("firmaValida"));

        long ahora = System.currentTimeMillis();
        String huella = Cripto.sha256Hex(Base64.getDecoder().decode(orden.texto("firma")));
        byte[] datos = DatosFirmados.deDecision(new IdOrden(idOrden), Decision.APROBADA,
                new NombreUsuario("autorizador1"), huella, MarcaTiempo.almacenada(ahora));
        imprimir("Decisión", enviar(peticion("DECIDIR_ORDEN", tokenAutorizador).poner("idOrden", idOrden)
                .poner("decision", "APROBADA").poner("pin", PIN).poner("marcaTiempo", ahora)
                .poner("firma", firmar(llaveAutorizador, datos))));

        auditar();
        enviar(peticion("LOGOUT", tokenOperador));
        imprimir("Token después de LOGOUT (debe rechazarse)", enviar(peticion("LISTAR_MIS_ORDENES", tokenOperador)));
    }

    private void tokenAlterado() throws Exception {
        String token = login("operador1");
        imprimir("Token original", enviar(peticion("LISTAR_MIS_ORDENES", token)));
        imprimir("Token con un bit alterado", enviar(peticion("LISTAR_MIS_ORDENES", PruebasSinBaseDeDatos.alterarCarga(token))));
    }

    private void firmaAlterada() throws Exception {
        String token = login("operador1");
        PrivateKey llave = asegurarLlave("operador1", token);
        System.out.println("Firmado 1500.00, enviado 9500.00:");
        crearOrden(token, llave, "1500.00", "9500.00");
    }

    private void hmacAlterado() throws Exception {
        byte[] trama = canal.sellar(new Mensaje().poner("accion", "LOGIN").poner("usuario", "operador1"),
                System.currentTimeMillis());
        trama[trama.length - 3] ^= 0x01;
        try (Socket socket = new Socket(host, puerto)) {
            OutputStream salida = socket.getOutputStream();
            salida.write(trama);
            salida.write('\n');
            salida.flush();
            byte[] respuesta = CanalSeguroProxy.leerTrama(new BufferedInputStream(socket.getInputStream()));
            System.out.println(respuesta == null ? "El servidor cerró la conexión sin responder (HMAC rechazado)"
                    : "ERROR: el servidor respondió a una trama alterada");
        }
    }

    private void auditar() throws Exception {
        String token = login("auditor1");
        imprimir("Auditoría", enviar(peticion("AUDITAR_BITACORA", token)));
    }

    private String crearOrden(String token, PrivateKey llave, String montoFirmado, String montoEnviado) throws Exception {
        long ahora = System.currentTimeMillis();
        byte[] documento = ("Factura de prueba " + ahora).getBytes(StandardCharsets.UTF_8);
        byte[] datos = DatosFirmados.deOrden(new NombreUsuario("operador1"), new Monto(montoFirmado),
                new Beneficiario("Proveedora del Golfo SA"), new Descripcion("Pago de factura de insumos"),
                Cripto.sha256Hex(documento), MarcaTiempo.almacenada(ahora));
        Mensaje respuesta = enviar(peticion("CREAR_ORDEN", token).poner("monto", montoEnviado)
                .poner("beneficiario", "Proveedora del Golfo SA").poner("descripcion", "Pago de factura de insumos")
                .ponerBytes("documento", documento).poner("marcaTiempo", ahora).poner("firma", firmar(llave, datos)));
        imprimir("Crear orden", respuesta);
        return respuesta.textoOpcional("idOrden", "");
    }

    private String login(String usuario) throws Exception {
        Mensaje respuesta = enviar(new Mensaje().poner("accion", "LOGIN").poner("ipCliente", "127.0.0.1")
                .poner("usuario", usuario).poner("contrasena", CONTRASENA).poner("pin", PIN));
        imprimir("Login " + usuario, respuesta);
        return respuesta.texto("token");
    }

    /** Llave local de prueba (en el cliente real va en un KeyStore protegido). */
    private PrivateKey asegurarLlave(String usuario, String token) throws Exception {
        File archivo = new File("llaves-prueba", usuario + ".pkcs8");
        if (archivo.exists()) {
            byte[] pkcs8 = Base64.getDecoder().decode(Files.readAllBytes(archivo.toPath()));
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        }
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        KeyPair par = generador.generateKeyPair();
        archivo.getParentFile().mkdirs();
        Files.write(archivo.toPath(), Base64.getEncoder().encode(par.getPrivate().getEncoded()));
        imprimir("Registrar llave " + usuario, enviar(peticion("REGISTRAR_LLAVE", token)
                .poner("llavePublica", Base64.getEncoder().encodeToString(par.getPublic().getEncoded()))));
        return par.getPrivate();
    }

    private static String firmar(PrivateKey llave, byte[] datos) throws Exception {
        Signature firmador = Signature.getInstance("SHA256withRSA");
        firmador.initSign(llave);
        firmador.update(datos);
        return Base64.getEncoder().encodeToString(firmador.sign());
    }

    private static Mensaje peticion(String accion, String token) {
        return new Mensaje().poner("accion", accion).poner("token", token).poner("ipCliente", "127.0.0.1");
    }

    private Mensaje enviar(Mensaje peticion) throws Exception {
        try (Socket socket = new Socket(host, puerto)) {
            OutputStream salida = socket.getOutputStream();
            salida.write(canal.sellar(peticion, System.currentTimeMillis()));
            salida.write('\n');
            salida.flush();
            InputStream entrada = new BufferedInputStream(socket.getInputStream());
            byte[] respuesta = CanalSeguroProxy.leerTrama(entrada);
            if (respuesta == null) {
                return Mensaje.error("El servidor cerró la conexión");
            }
            return canal.abrir(respuesta, System.currentTimeMillis());
        }
    }

    private static void imprimir(String titulo, Mensaje respuesta) {
        System.out.println(titulo + ": " + respuesta.textoOpcional("estado", "?") + " "
                + respuesta.textoOpcional("mensaje", "") + respuesta.textoOpcional("alerta", "")
                + respuesta.textoOpcional("estadoOrden", "") + (respuesta.contiene("total") ? " total=" + respuesta.texto("total") : "")
                + (respuesta.contiene("integra") ? " integra=" + respuesta.texto("integra") : ""));
    }
}
