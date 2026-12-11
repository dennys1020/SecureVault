package securevault.nucleo.repositorio;

public final class RegistroRepositorios {

    private final UsuarioRepositorio usuarioRepositorio;
    private final OrdenRepositorio ordenRepositorio;
    private final TokenRevocadoRepositorio tokenRevocadoRepositorio;
    private final BitacoraSeguridadRepositorio bitacoraSeguridadRepositorio;

    public RegistroRepositorios(ConexionBaseDatosAdministrador conexionAdministrador) {
        this.usuarioRepositorio = new UsuarioRepositorio(conexionAdministrador);
        this.ordenRepositorio = new OrdenRepositorio(conexionAdministrador);
        this.tokenRevocadoRepositorio = new TokenRevocadoRepositorio(conexionAdministrador);
        this.bitacoraSeguridadRepositorio = new BitacoraSeguridadRepositorio(conexionAdministrador);
    }

    public UsuarioRepositorio getUsuarioRepositorio() {
        return usuarioRepositorio;
    }

    public OrdenRepositorio getOrdenRepositorio() {
        return ordenRepositorio;
    }

    public TokenRevocadoRepositorio getTokenRevocadoRepositorio() {
        return tokenRevocadoRepositorio;
    }

    public BitacoraSeguridadRepositorio getBitacoraSeguridadRepositorio() {
        return bitacoraSeguridadRepositorio;
    }
}
