import 'reflect-metadata';
import { AppModule } from './app.module.js';
import { createConfiguredApp } from './app-factory.js';

async function bootstrap(){
 const app=await createConfiguredApp(AppModule);
 app.setGlobalPrefix('api');
 app.enableShutdownHooks();
 const port=Number(process.env.CHAIN_VERIFY_API_PORT||process.env.PORT||3001);
 await app.listen(port,'0.0.0.0');
}
void bootstrap();
