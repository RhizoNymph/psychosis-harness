#include <stdio.h>
#include <string.h>
int main(void){
    FILE *f=fopen("request.toml","r");
    char buf[128],unit[32]="";
    int seed=0,variant=0;
    while(fgets(buf,sizeof buf,f)){
        if(strstr(buf,"condition = \"variant\""))variant=1;
        sscanf(buf,"unit_key = \"%31[a-z0-9]",unit);
        sscanf(buf,"seed = %d",&seed);
    }
    if(!seed || !*unit)return 2;
    f=fopen("outputs/value.txt","w");
    fprintf(f,"%d\n",seed+variant);
    if(fclose(f))return 3;
    f=fopen("outputs/result.toml","w");
    fprintf(f,"interface_version=1\n[[artifacts]]\nname='value_file'\npath='value.txt'\nmedia_type='text/plain'\n"
              "[[observations]]\nmetric='score'\nvalue=%d\nunit='points'\nunit_key='%s'\nn=1\nartifact='value_file'\nlocator='line 1'\n",seed+variant,unit);
    return fclose(f);
}
