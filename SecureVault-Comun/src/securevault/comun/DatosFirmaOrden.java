package securevault.comun;

public class DatosFirmaOrden {

    private NombreUsuario solicitante;
    private Monto monto;
    private Beneficiario beneficiario;
    private Descripcion descripcion;
    private String hashDocumento;
    private MarcaTiempo marcaTiempo;

    public DatosFirmaOrden() {
    }

    public NombreUsuario getSolicitante() {
        return solicitante;
    }

    public void setSolicitante(NombreUsuario solicitante) {
        this.solicitante = solicitante;
    }

    public Monto getMonto() {
        return monto;
    }

    public void setMonto(Monto monto) {
        this.monto = monto;
    }

    public Beneficiario getBeneficiario() {
        return beneficiario;
    }

    public void setBeneficiario(Beneficiario beneficiario) {
        this.beneficiario = beneficiario;
    }

    public Descripcion getDescripcion() {
        return descripcion;
    }

    public void setDescripcion(Descripcion descripcion) {
        this.descripcion = descripcion;
    }

    public String getHashDocumento() {
        return hashDocumento;
    }

    public void setHashDocumento(String hashDocumento) {
        this.hashDocumento = hashDocumento;
    }

    public MarcaTiempo getMarcaTiempo() {
        return marcaTiempo;
    }

    public void setMarcaTiempo(MarcaTiempo marcaTiempo) {
        this.marcaTiempo = marcaTiempo;
    }
}
