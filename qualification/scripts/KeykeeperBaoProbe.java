import com.google.gson.*;
import net.datamancy.keykeeper.*;
import java.net.URI;
import java.util.*;

/** Real Keykeeper Vault/Store against scoped native OpenBao; fixture principals, not an OIDC login. */
public class KeykeeperBaoProbe {
    static void require(boolean v) {if(!v)throw new IllegalStateException("Private Keykeeper assertion failed");}
    static void denied(Runnable op) {try{op.run();}catch(Denied expected){return;}throw new IllegalStateException("Access was not denied");}
    public static void main(String[] args) {
        try {
            JsonObject in=JsonParser.parseString(new String(System.in.readNBytes(32769),java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
            OpenBaoStore store=new OpenBaoStore(URI.create("https://bao:8200"),in.get("mount").getAsString(),in.get("token").getAsString(),true);
            Principal owner=new Principal("https://fixture.invalid", "owner", PrincipalKind.HUMAN);
            Principal agent=new Principal("https://fixture.invalid", "agent", PrincipalKind.AGENT);
            List<AuditEvent> events=new ArrayList<>();
            Vault vault=new Vault(store, bearer -> null, events::add);
            String value=in.get("value").getAsString(), id;
            if(in.has("item")) {
                id=in.get("item").getAsString();require(vault.read(owner,id).equals(value+"-edited"));denied(()->vault.read(agent,id));
                require(vault.list(owner).stream().anyMatch(m->m.getId().equals(id)));
            } else {
                id=vault.create(owner,value).getId();
                denied(()->vault.read(agent,id));
                vault.share(owner,id,new Grant(agent,Set.of(Right.READ)));
                require(vault.read(agent,id).equals(value));
                denied(()->vault.edit(agent,id,"forbidden"));
                denied(()->vault.share(agent,id,new Grant(agent,Set.of(Right.READ,Right.EDIT))));
                vault.share(owner,id,new Grant(agent,Set.of(Right.READ,Right.EDIT)));
                StoredCredential old=store.get(id);vault.edit(agent,id,value+"-edited");
                boolean conflict=false;try{store.put(old,old.getVersion());}catch(Conflict e){conflict=true;}require(conflict);
                vault.revoke(owner,id,agent);denied(()->vault.read(agent,id));
                require(vault.read(owner,id).equals(value+"-edited"));require(vault.list(agent).isEmpty());
            }
            require(events.stream().noneMatch(e->e.toString().contains(value)||e.toString().contains(in.get("token").getAsString())));
            JsonObject out=new JsonObject();out.addProperty("passed",true);out.addProperty("item",id);out.addProperty("nativeKeykeeperStore",true);
            out.addProperty("identityAuthenticationTest",false);out.addProperty("fullStackAcceptance",false);System.out.println(out);
        }catch(Exception e){System.err.println("Private Keykeeper/OpenBao probe failed: "+e.getClass().getSimpleName());System.exit(1);}
    }
}
