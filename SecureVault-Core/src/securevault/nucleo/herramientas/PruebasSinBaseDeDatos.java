package securevault.nucleo.herramientas;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import securevault.comun.Beneficiario;
import securevault.comun.CampoMensaje;
import securevault.comun.CanalSeguroProxy;
import securevault.comun.CriptoComun;
import securevault.comun.DatosFirmaOrden;
import securevault.comun.DatosFirmadosComun;
import securevault.comun.Descripcion;
import securevault.comun.FirmaRsaComun;
import securevault.comun.MarcaTiempo;
import securevault.comun.Mensaje;
import securevault.comun.Monto;
import securevault.comun.NombreUsuario;
import securevault.comun.RegistroOperacionesComun;
import securevault.comun.Rol;
import securevault.comun.ValidacionExcepcion;
import securevault.comun.ViolacionSeguridadExcepcion;
import securevault.nucleo.dominio.ReclamosToken;
import securevault.nucleo.dominio.RegistroBitacora;
import securevault.nucleo.dominio.SecretoDeUnSoloUso;
import securevault.nucleo.dominio.UsuarioRegistrado;
import securevault.nucleo.repositorio.BitacoraSeguridadRepositorio;
import securevault.nucleo.seguridad.CifradoEnReposo;
import securevault.nucleo.seguridad.HashSecreto;
import securevault.nucleo.seguridad.TokenAccesoServicio;

public final class PruebasSinBaseDeDatos {

    private static final Logger REGISTRADOR = Logger.getLogger(PruebasSinBaseDeDatos.class.getName());
    private static final int BYTES_LLAVE = 32;
    private static final String ID_LLAVE_ACCESO = "proxy-01";
    private static final String OPERADOR = "operador1";
    private static final long ID_OPERADOR = 7L;
    private static final long EDAD_TRAMA_VIEJA_MILISEGUNDOS = 60 * 1000L;
    private static final long EDAD_TOKEN_EXPIRADO_MILISEGUNDOS = 16 * 60 * 1000L;
    private static final int DESPLAZAMIENTO_TRAMA_ALTERADA = 5;
    private static final int INDICE_FIRMA_ALTERADA = 10;
    private static final int INDICE_CARGA_ALTERADA = 12;
    private static final int BIT_INVERTIDO = 0x01;
    private static final String SEPARADOR_TOKEN = ".";
    private static final String PATRON_SEPARADOR_TOKEN = Pattern.quote(SEPARADOR_TOKEN);
    private static final int INDICE_ENCABEZADO = 0;
    private static final int INDICE_CARGA = 1;
    private static final int INDICE_FIRMA = 2;
    private static final String ENCABEZADO_SIN_ALGORITMO = "{\"alg\":\"none\",\"typ\":\"SVT\"}";
    private static final String ALGORITMO_LLAVE = "RSA";
    private static final int BITS_LLAVE = 2048;
    private static final String BENEFICIARIO = "Proveedora del Golfo SA";
    private static final String DESCRIPCION = "Pago de factura 001";
    private static final String DOCUMENTO = "pdf";
    private static final String MONTO_FIRMADO = "1500";
    private static final String MONTO_CAMBIADO = "1501";
    private static final String COLUMNA_BENEFICIARIO = "beneficiario";
    private static final String COLUMNA_DESCRIPCION = "descripcion";
    private static final String CONTRASENA_DEMO = "SecureVault#2026";
    private static final String CONTRASENA_INCORRECTA = "SecureVault#2027";
    private static final String PIN_DEMO = "246810";
    private static final char CARACTER_NULO = '\0';
    private static final int PRIMER_INDICE_PIN = 0;
    private static final int ULTIMO_INDICE_PIN = 5;
    private static final String FECHA_BITACORA = "2026-12-05 10:00:00.000";
    private static final String DETALLE_BITACORA = "sesión";
    private static final String IP_BITACORA = "127.0.0.1";
    private static final String ACCION_LOGIN = "LOGIN";
    private static final int CODIGO_SALIDA_EXITO = 0;
    private static final int CODIGO_SALIDA_FALLO = 1;
    private static final String VERIFICACION_APROBADA = "[OK]    {0}";
    private static final String VERIFICACION_FALLIDA = "[FALLA] {0}";
    private static final String TODAS_APROBADAS = "TODAS LAS PRUEBAS PASARON";
    private static final String ALGUNAS_FALLARON = "{0} PRUEBAS FALLARON";

    private static int verificacionesFallidas;

    private PruebasSinBaseDeDatos() {
    }

    public static void main(String[] argumentos) throws GeneralSecurityException {
        RegistroOperacionesComun.habilitarSalidaConsola();
        long ahora = System.currentTimeMillis();
        verificarCanalProxy(ahora);
        verificarTokenAcceso(ahora);
        verificarFirmas(ahora);
        verificarSecretosYCifrado();
        verificarValidacionYHashBitacora();
        if (verificacionesFallidas == 0) {
            REGISTRADOR.log(Level.INFO, TODAS_APROBADAS);
        } else {
            REGISTRADOR.log(Level.SEVERE, ALGUNAS_FALLARON, verificacionesFallidas);
        }
        System.exit(verificacionesFallidas == 0 ? CODIGO_SALIDA_EXITO : CODIGO_SALIDA_FALLO);
    }

    static String alterarCarga(String token) {
        String[] partes = token.split(PATRON_SEPARADOR_TOKEN);
        byte[] carga = Base64.getUrlDecoder().decode(partes[INDICE_CARGA]);
        carga[INDICE_CARGA_ALTERADA] ^= BIT_INVERTIDO;
        return partes[INDICE_ENCABEZADO] + SEPARADOR_TOKEN + CriptoComun.aBase64Url(carga)
                + SEPARADOR_TOKEN + partes[INDICE_FIRMA];
    }

    private static void verificarCanalProxy(long ahora) {
        byte[] llavePrecompartida = CriptoComun.generarBytesAleatorios(BYTES_LLAVE);
        CanalSeguroProxy canalProxy = new CanalSeguroProxy(ID_LLAVE_ACCESO, llavePrecompartida);
        CanalSeguroProxy canalServidor = new CanalSeguroProxy(ID_LLAVE_ACCESO, llavePrecompartida);
        byte[] trama = canalProxy.sellar(construirMensajeLogin().poner(CampoMensaje.USUARIO, OPERADOR), ahora);
        comprobar(OPERADOR.equals(canalServidor.abrir(trama, ahora).getTexto(CampoMensaje.USUARIO)),
                "trama válida se abre");
        comprobar(lanzaViolacionSeguridad(() -> canalServidor.abrir(trama, ahora)),
                "trama repetida (replay) se rechaza");
        byte[] tramaAlterada = canalProxy.sellar(construirMensajeLogin(), ahora);
        tramaAlterada[tramaAlterada.length - DESPLAZAMIENTO_TRAMA_ALTERADA] ^= BIT_INVERTIDO;
        comprobar(lanzaViolacionSeguridad(() -> canalServidor.abrir(tramaAlterada, ahora)),
                "trama con un bit alterado se rechaza");
        byte[] tramaVieja = canalProxy.sellar(construirMensajeLogin(), ahora - EDAD_TRAMA_VIEJA_MILISEGUNDOS);
        comprobar(lanzaViolacionSeguridad(() -> canalServidor.abrir(tramaVieja, ahora)),
                "trama fuera de la ventana de tiempo se rechaza");
        CanalSeguroProxy canalIntruso = new CanalSeguroProxy(ID_LLAVE_ACCESO,
                CriptoComun.generarBytesAleatorios(BYTES_LLAVE));
        byte[] tramaAjena = canalIntruso.sellar(construirMensajeLogin(), ahora);
        comprobar(lanzaViolacionSeguridad(() -> canalServidor.abrir(tramaAjena, ahora)),
                "trama firmada con otra PSK se rechaza");
        comprobar(!new String(trama, StandardCharsets.US_ASCII).contains(OPERADOR), "el usuario no viaja en claro");
    }

    private static void verificarTokenAcceso(long ahora) {
        TokenAccesoServicio tokenAccesoServicio =
                new TokenAccesoServicio(CriptoComun.generarBytesAleatorios(BYTES_LLAVE));
        UsuarioRegistrado usuario = new UsuarioRegistrado();
        usuario.setId(ID_OPERADOR);
        usuario.setNombreUsuario(new NombreUsuario(OPERADOR));
        usuario.setRol(Rol.OPERADOR);
        ReclamosToken reclamos = tokenAccesoServicio.emitirToken(usuario, ahora);
        comprobar(tokenAccesoServicio.verificarToken(reclamos.getToken(), ahora).getIdUsuario() == ID_OPERADOR,
                "token válido se acepta");
        String tokenAlterado = alterarCarga(reclamos.getToken());
        comprobar(lanzaViolacionSeguridad(() -> tokenAccesoServicio.verificarToken(tokenAlterado, ahora)),
                "token con un bit alterado en el payload se rechaza");
        String[] partes = reclamos.getToken().split(PATRON_SEPARADOR_TOKEN);
        String tokenSinAlgoritmo = CriptoComun.aBase64Url(CriptoComun.aUtf8(ENCABEZADO_SIN_ALGORITMO)) + SEPARADOR_TOKEN
                + partes[INDICE_CARGA] + SEPARADOR_TOKEN;
        comprobar(lanzaViolacionSeguridad(() -> tokenAccesoServicio.verificarToken(tokenSinAlgoritmo, ahora)),
                "token con alg none se rechaza");
        comprobar(lanzaViolacionSeguridad(() -> tokenAccesoServicio.verificarToken(reclamos.getToken(),
                ahora + EDAD_TOKEN_EXPIRADO_MILISEGUNDOS)), "token expirado se rechaza");
    }

    private static void verificarFirmas(long ahora) throws GeneralSecurityException {
        KeyPairGenerator generadorParLlaves = KeyPairGenerator.getInstance(ALGORITMO_LLAVE);
        generadorParLlaves.initialize(BITS_LLAVE);
        KeyPair parLlaves = generadorParLlaves.generateKeyPair();
        MarcaTiempo marcaTiempo = MarcaTiempo.desdeTextoReciente(Long.toString(ahora), ahora);
        byte[] datosFirmados = DatosFirmadosComun.paraOrden(construirOrden(MONTO_FIRMADO, marcaTiempo));
        byte[] firma = FirmaRsaComun.firmar(parLlaves.getPrivate(), datosFirmados);
        comprobar(FirmaRsaComun.verificar(parLlaves.getPublic(), datosFirmados, firma), "firma válida se acepta");
        byte[] otrosDatos = DatosFirmadosComun.paraOrden(construirOrden(MONTO_CAMBIADO, marcaTiempo));
        comprobar(!FirmaRsaComun.verificar(parLlaves.getPublic(), otrosDatos, firma),
                "monto cambiado invalida la firma");
        firma[INDICE_FIRMA_ALTERADA] ^= BIT_INVERTIDO;
        comprobar(!FirmaRsaComun.verificar(parLlaves.getPublic(), datosFirmados, firma),
                "firma con un bit alterado se rechaza");
    }

    private static void verificarSecretosYCifrado() {
        CifradoEnReposo cifradoEnReposo = new CifradoEnReposo(CriptoComun.generarBytesAleatorios(BYTES_LLAVE));
        String valorAlmacenado = cifradoEnReposo.cifrarTexto(COLUMNA_BENEFICIARIO, BENEFICIARIO);
        comprobar(BENEFICIARIO.equals(cifradoEnReposo.descifrarTexto(COLUMNA_BENEFICIARIO, valorAlmacenado)),
                "cifrado en reposo ida y vuelta");
        comprobar(lanzaViolacionSeguridad(() -> cifradoEnReposo.descifrarTexto(COLUMNA_DESCRIPCION, valorAlmacenado)),
                "valor movido a otra columna no se descifra");
        String hash = HashSecreto.hash(CONTRASENA_DEMO.toCharArray());
        comprobar(HashSecreto.verificar(CONTRASENA_DEMO.toCharArray(), hash), "contraseña correcta");
        comprobar(!HashSecreto.verificar(CONTRASENA_INCORRECTA.toCharArray(), hash), "contraseña incorrecta");
        char[] pin = PIN_DEMO.toCharArray();
        try (SecretoDeUnSoloUso secreto = SecretoDeUnSoloUso.dePin(pin)) {
            secreto.leer();
            comprobar(lanzaCualquierExcepcion(secreto::leer), "un secreto solo se lee una vez");
        }
        boolean esPinBorrado = pin[PRIMER_INDICE_PIN] == CARACTER_NULO && pin[ULTIMO_INDICE_PIN] == CARACTER_NULO;
        comprobar(esPinBorrado, "el PIN queda en ceros al cerrar");
    }

    private static void verificarValidacionYHashBitacora() {
        comprobar(lanzaValidacion(() -> new Monto("-5")), "monto negativo se rechaza");
        comprobar(lanzaValidacion(() -> new Monto("10000000.01")), "monto mayor al tope se rechaza");
        comprobar(lanzaValidacion(() -> new NombreUsuario("admin' OR '1'='1")), "inyección SQL en usuario se rechaza");
        comprobar(lanzaValidacion(() -> new Descripcion("hola|SV-ORDEN")), "'|' en descripción se rechaza");
        comprobar("1500.00".equals(new Monto(MONTO_FIRMADO).aTextoCanonico()), "monto canónico con 2 decimales");
        RegistroBitacora registro = RegistroBitacora.paraAnonimo(ACCION_LOGIN, DETALLE_BITACORA, IP_BITACORA);
        registro.setIdUsuario(1L);
        registro.setNombreUsuario(OPERADOR);
        registro.setResultado(RegistroBitacora.RESULTADO_EXITO);
        registro.setFecha(FECHA_BITACORA);
        registro.setHashAnterior(BitacoraSeguridadRepositorio.HASH_GENESIS);
        String hashOriginal = BitacoraSeguridadRepositorio.calcularHash(registro);
        registro.setDetalle(DETALLE_BITACORA + SEPARADOR_TOKEN);
        comprobar(!hashOriginal.equals(BitacoraSeguridadRepositorio.calcularHash(registro)),
                "cambiar un carácter del detalle cambia el SHA-256");
    }

    private static Mensaje construirMensajeLogin() {
        return new Mensaje().poner(CampoMensaje.ACCION, ACCION_LOGIN);
    }

    private static DatosFirmaOrden construirOrden(String monto, MarcaTiempo marcaTiempo) {
        DatosFirmaOrden orden = new DatosFirmaOrden();
        orden.setSolicitante(new NombreUsuario(OPERADOR));
        orden.setMonto(new Monto(monto));
        orden.setBeneficiario(new Beneficiario(BENEFICIARIO));
        orden.setDescripcion(new Descripcion(DESCRIPCION));
        orden.setHashDocumento(CriptoComun.sha256Hex(CriptoComun.aUtf8(DOCUMENTO)));
        orden.setMarcaTiempo(marcaTiempo);
        return orden;
    }

    private static void comprobar(boolean condicion, String nombre) {
        if (condicion) {
            REGISTRADOR.log(Level.INFO, VERIFICACION_APROBADA, nombre);
        } else {
            REGISTRADOR.log(Level.SEVERE, VERIFICACION_FALLIDA, nombre);
            verificacionesFallidas++;
        }
    }

    private static boolean lanzaViolacionSeguridad(AccionVerificada accion) {
        boolean esLanzada = false;
        try {
            accion.run();
        } catch (ViolacionSeguridadExcepcion e) {
            esLanzada = true;
        } catch (Exception e) {
            esLanzada = false;
        }
        return esLanzada;
    }

    private static boolean lanzaValidacion(AccionVerificada accion) {
        boolean esLanzada = false;
        try {
            accion.run();
        } catch (ValidacionExcepcion e) {
            esLanzada = true;
        } catch (Exception e) {
            esLanzada = false;
        }
        return esLanzada;
    }

    private static boolean lanzaCualquierExcepcion(AccionVerificada accion) {
        boolean esLanzada = false;
        try {
            accion.run();
        } catch (Exception e) {
            esLanzada = true;
        }
        return esLanzada;
    }

    private interface AccionVerificada {

        void run() throws Exception;
    }
}
