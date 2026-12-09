package securevault.consola.herramientas;

import securevault.comun.AccionPermitida;
import securevault.comun.CanalCliente;
import securevault.comun.ContextoSesion;
import securevault.comun.Mensaje;
import securevault.comun.SaludoProxy;
import securevault.comun.TransporteTramas;
import securevault.comun.ValidadorCertificadoProxy;
import securevault.comun.VariablesEntorno;
import securevault.consola.ConfiguracionProxy;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.security.PublicKey;
import java.security.cert.X509Certificate;

/**
 * Cliente mínimo para probar el proxy de punta a punta sin el cliente JavaFX (también sirve para las evidencias
 * de Wireshark y de rate limiting). Valida el certificado del proxy igual que lo hará el cliente real.
 *
 * Variables: SV_CA_CERTIFICADO (ruta de ca.cer), SV_PRUEBA_CONTRASENA y SV_PRUEBA_PIN (las del usuario de prueba);
 * opcionales SV_PROXY_DIRECCION (127.0.0.1) y SV_PROXY_PUERTO (8443).
 *
 *   java -cp out securevault.consola.herramientas.ClienteDePruebaProxy login operador1
 *   java -cp out securevault.consola.herramientas.ClienteDePruebaProxy accion-no-permitida
 */
public final class ClienteDePruebaProxy implements AutoCloseable {

    private static final String PRUEBA_LOGIN = "login";
    private static final String PRUEBA_ACCION_NO_PERMITIDA = "accion-no-permitida";
    private static final String USO = "Uso: ClienteDePruebaProxy login <usuario> | accion-no-permitida";
    private static final int INDICE_PRUEBA = 0;
    private static final int INDICE_USUARIO = 1;
    private static final int ARGUMENTOS_DE_LOGIN = 2;
    private static final String VARIABLE_DIRECCION = "SV_PROXY_DIRECCION";
    private static final String DIRECCION_POR_DEFECTO = "127.0.0.1";
    private static final String VARIABLE_CERTIFICADO_CA = "SV_CA_CERTIFICADO";
    private static final String VARIABLE_CONTRASENA = "SV_PRUEBA_CONTRASENA";
    private static final String VARIABLE_PIN = "SV_PRUEBA_PIN";
    private static final String CAMPO_USUARIO = "usuario";
    private static final String CAMPO_CONTRASENA = "contrasena";
    private static final String CAMPO_PIN = "pin";
    private static final String CAMPO_TOKEN = "token";
    private static final String CAMPO_ROL = "rol";
    private static final String SIN_VALOR = "-";
    private static final String ACCION_INEXISTENTE = "BORRAR_TODO";
    private static final String CERTIFICADO_VALIDO = "Certificado del proxy validado contra la CA";
    private static final String RESPUESTA_LOGIN = "LOGIN: ";
    private static final String RESPUESTA_LOGOUT = "LOGOUT: ";
    private static final String SEPARADOR = " ";
    private static final String PROXY_CERRO_LA_CONEXION =
            "El proxy cerró la conexión sin responder (acción fuera de la lista blanca)";
    private static final String PROXY_RESPONDIO =
            "FALLA: el proxy reenvió una acción que no está en la lista blanca";

    private final Socket socket;
    private final InputStream entrada;
    private final OutputStream salida;
    private final CanalCliente canal;

    private ClienteDePruebaProxy(Socket socket, InputStream entrada, OutputStream salida, CanalCliente canal) {
        this.socket = socket;
        this.entrada = entrada;
        this.salida = salida;
        this.canal = canal;
    }

    public static void main(String[] argumentos) throws Exception {
        String prueba = argumentos.length > INDICE_PRUEBA ? argumentos[INDICE_PRUEBA] : SIN_VALOR;
        try (ClienteDePruebaProxy cliente = conectar()) {
            if (PRUEBA_LOGIN.equals(prueba) && argumentos.length == ARGUMENTOS_DE_LOGIN) {
                cliente.iniciarYCerrarSesion(argumentos[INDICE_USUARIO]);
            } else if (PRUEBA_ACCION_NO_PERMITIDA.equals(prueba)) {
                cliente.enviarAccionNoPermitida();
            } else {
                System.out.println(USO);
            }
        }
    }

    /** Socket hacia el proxy configurado (SV_PROXY_DIRECCION y SV_PROXY_PUERTO), sin leer nada. */
    static Socket abrirSocket() throws IOException {
        return new Socket(VariablesEntorno.opcional(VARIABLE_DIRECCION, DIRECCION_POR_DEFECTO),
                VariablesEntorno.enteroOpcional(ConfiguracionProxy.VARIABLE_PUERTO,
                        ConfiguracionProxy.PUERTO_POR_DEFECTO));
    }

    /** Se conecta al proxy, lee el saludo CERT1 y valida el certificado antes de enviar nada. */
    static ClienteDePruebaProxy conectar() throws IOException {
        X509Certificate certificadoCa;
        try (InputStream archivoCa = new FileInputStream(VariablesEntorno.requerida(VARIABLE_CERTIFICADO_CA))) {
            certificadoCa = ValidadorCertificadoProxy.leerCertificado(archivoCa);
        }
        Socket socket = abrirSocket();
        try {
            InputStream entrada = new BufferedInputStream(socket.getInputStream());
            OutputStream salida = new BufferedOutputStream(socket.getOutputStream());
            byte[] saludo = TransporteTramas.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA);
            ValidadorCertificadoProxy validador = new ValidadorCertificadoProxy(certificadoCa);
            PublicKey llaveProxy = validador.validar(SaludoProxy.leerCertificado(saludo));
            System.out.println(CERTIFICADO_VALIDO);
            return new ClienteDePruebaProxy(socket, entrada, salida, new CanalCliente(llaveProxy));
        } catch (IOException | RuntimeException e) {
            socket.close();
            throw e;
        }
    }

    private void iniciarYCerrarSesion(String usuario) throws IOException {
        Mensaje login = peticion(AccionPermitida.LOGIN).poner(CAMPO_USUARIO, usuario)
                .poner(CAMPO_CONTRASENA, VariablesEntorno.requerida(VARIABLE_CONTRASENA))
                .poner(CAMPO_PIN, VariablesEntorno.requerida(VARIABLE_PIN));
        Mensaje respuesta = enviar(login);
        System.out.println(RESPUESTA_LOGIN + resumen(respuesta));
        if (respuesta.contiene(CAMPO_TOKEN)) {
            Mensaje logout = peticion(AccionPermitida.LOGOUT).poner(CAMPO_TOKEN, respuesta.texto(CAMPO_TOKEN));
            System.out.println(RESPUESTA_LOGOUT + resumen(enviar(logout)));
        }
    }

    private void enviarAccionNoPermitida() throws IOException {
        try {
            enviar(new Mensaje().poner(Mensaje.CAMPO_ACCION, ACCION_INEXISTENTE));
            System.out.println(PROXY_RESPONDIO);
        } catch (EOFException e) {
            System.out.println(PROXY_CERRO_LA_CONEXION);
        }
    }

    /** Cada petición usa una llave de sesión nueva, que se borra al salir del try. */
    Mensaje enviar(Mensaje peticion) throws IOException {
        try (ContextoSesion contexto = ContextoSesion.nuevo()) {
            TransporteTramas.escribir(salida, canal.sellarPeticion(peticion, contexto, System.currentTimeMillis()));
            byte[] respuesta = TransporteTramas.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA);
            return CanalCliente.abrirRespuesta(respuesta, contexto);
        } finally {
            peticion.limpiar();
        }
    }

    static Mensaje peticion(AccionPermitida accion) {
        return new Mensaje().poner(Mensaje.CAMPO_ACCION, accion.name());
    }

    private static String resumen(Mensaje respuesta) {
        return respuesta.texto(Mensaje.CAMPO_ESTADO) + SEPARADOR
                + respuesta.textoOpcional(CAMPO_ROL, respuesta.textoOpcional(Mensaje.CAMPO_MENSAJE, SIN_VALOR));
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }
}
