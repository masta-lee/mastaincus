let aliases
export function initialize(data){aliases=new Map(data.bindings)}
export async function resolve(specifier,context,next){const result=await next(specifier,context),target=aliases.get(result.url);return target?{...result,url:target}:result}
