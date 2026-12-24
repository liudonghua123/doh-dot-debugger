export namespace model {
	
	export class Answer {
	    name: string;
	    type: string;
	    class: string;
	    ttl: number;
	    data: string;
	
	    static createFrom(source: any = {}) {
	        return new Answer(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.type = source["type"];
	        this.class = source["class"];
	        this.ttl = source["ttl"];
	        this.data = source["data"];
	    }
	}
	export class Field {
	    id: string;
	    label: string;
	    value?: string;
	    start: number;
	    length: number;
	    layer: string;
	    severity?: string;
	    children?: Field[];
	
	    static createFrom(source: any = {}) {
	        return new Field(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.value = source["value"];
	        this.start = source["start"];
	        this.length = source["length"];
	        this.layer = source["layer"];
	        this.severity = source["severity"];
	        this.children = this.convertValues(source["children"], Field);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Layer {
	    key: string;
	    name: string;
	    start: number;
	    length: number;
	    color: string;
	    summary?: string;
	
	    static createFrom(source: any = {}) {
	        return new Layer(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.key = source["key"];
	        this.name = source["name"];
	        this.start = source["start"];
	        this.length = source["length"];
	        this.color = source["color"];
	        this.summary = source["summary"];
	    }
	}
	export class LogEntry {
	    time: string;
	    stage: string;
	    level: string;
	    message: string;
	
	    static createFrom(source: any = {}) {
	        return new LogEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.time = source["time"];
	        this.stage = source["stage"];
	        this.level = source["level"];
	        this.message = source["message"];
	    }
	}
	export class Segment {
	    start: number;
	    length: number;
	    kind: string;
	    label: string;
	
	    static createFrom(source: any = {}) {
	        return new Segment(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.start = source["start"];
	        this.length = source["length"];
	        this.kind = source["kind"];
	        this.label = source["label"];
	    }
	}
	export class Packet {
	    id: number;
	    timestamp: string;
	    timeMs: number;
	    direction: string;
	    protocol: string;
	    length: number;
	    summary: string;
	    hex: string;
	    segments: Segment[];
	    layers: Layer[];
	    fields: Field[];
	    flags?: string[];
	
	    static createFrom(source: any = {}) {
	        return new Packet(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.timestamp = source["timestamp"];
	        this.timeMs = source["timeMs"];
	        this.direction = source["direction"];
	        this.protocol = source["protocol"];
	        this.length = source["length"];
	        this.summary = source["summary"];
	        this.hex = source["hex"];
	        this.segments = this.convertValues(source["segments"], Segment);
	        this.layers = this.convertValues(source["layers"], Layer);
	        this.fields = this.convertValues(source["fields"], Field);
	        this.flags = source["flags"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Preset {
	    id: string;
	    name: string;
	    endpoint: string;
	    mode: string;
	    note: string;
	
	    static createFrom(source: any = {}) {
	        return new Preset(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.endpoint = source["endpoint"];
	        this.mode = source["mode"];
	        this.note = source["note"];
	    }
	}
	export class QueryRequest {
	    mode: string;
	    endpoint: string;
	    name: string;
	    qtype: string;
	    method: string;
	    rd: boolean;
	    cd: boolean;
	    do: boolean;
	    edns: boolean;
	    ednsSubnet: string;
	    insecureSkipVerify: boolean;
	    timeoutMs: number;
	
	    static createFrom(source: any = {}) {
	        return new QueryRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.mode = source["mode"];
	        this.endpoint = source["endpoint"];
	        this.name = source["name"];
	        this.qtype = source["qtype"];
	        this.method = source["method"];
	        this.rd = source["rd"];
	        this.cd = source["cd"];
	        this.do = source["do"];
	        this.edns = source["edns"];
	        this.ednsSubnet = source["ednsSubnet"];
	        this.insecureSkipVerify = source["insecureSkipVerify"];
	        this.timeoutMs = source["timeoutMs"];
	    }
	}
	export class ReleaseAsset {
	    name: string;
	    downloadUrl: string;
	    size: number;
	    contentType: string;
	
	    static createFrom(source: any = {}) {
	        return new ReleaseAsset(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.downloadUrl = source["downloadUrl"];
	        this.size = source["size"];
	        this.contentType = source["contentType"];
	    }
	}
	
	export class Timing {
	    label: string;
	    ms: number;
	
	    static createFrom(source: any = {}) {
	        return new Timing(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.label = source["label"];
	        this.ms = source["ms"];
	    }
	}
	export class Session {
	    id: string;
	    mode: string;
	    endpoint: string;
	    queryName: string;
	    queryType: string;
	    status: string;
	    error?: string;
	    startedAt: string;
	    totalMs: number;
	    packets: Packet[];
	    timings: Timing[];
	    logs: LogEntry[];
	    summary: string;
	    jsonText?: string;
	    tlsServer?: string;
	    alpn?: string;
	    tlsVersion?: string;
	    cipher?: string;
	    httpStatus?: number;
	    dnsStatus?: string;
	    answers?: Answer[];
	
	    static createFrom(source: any = {}) {
	        return new Session(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.mode = source["mode"];
	        this.endpoint = source["endpoint"];
	        this.queryName = source["queryName"];
	        this.queryType = source["queryType"];
	        this.status = source["status"];
	        this.error = source["error"];
	        this.startedAt = source["startedAt"];
	        this.totalMs = source["totalMs"];
	        this.packets = this.convertValues(source["packets"], Packet);
	        this.timings = this.convertValues(source["timings"], Timing);
	        this.logs = this.convertValues(source["logs"], LogEntry);
	        this.summary = source["summary"];
	        this.jsonText = source["jsonText"];
	        this.tlsServer = source["tlsServer"];
	        this.alpn = source["alpn"];
	        this.tlsVersion = source["tlsVersion"];
	        this.cipher = source["cipher"];
	        this.httpStatus = source["httpStatus"];
	        this.dnsStatus = source["dnsStatus"];
	        this.answers = this.convertValues(source["answers"], Answer);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class UpdateConfig {
	    autoCheck: boolean;
	    checkedAt: number;
	
	    static createFrom(source: any = {}) {
	        return new UpdateConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.autoCheck = source["autoCheck"];
	        this.checkedAt = source["checkedAt"];
	    }
	}
	export class UpdateInfo {
	    hasUpdate: boolean;
	    currentVersion: string;
	    latestVersion: string;
	    tagName: string;
	    releaseUrl: string;
	    publishedAt: string;
	    notes: string;
	    prerelease: boolean;
	    assets: ReleaseAsset[];
	    suggestedAsset?: ReleaseAsset;
	    checkedAt: number;
	    fromCache: boolean;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new UpdateInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.hasUpdate = source["hasUpdate"];
	        this.currentVersion = source["currentVersion"];
	        this.latestVersion = source["latestVersion"];
	        this.tagName = source["tagName"];
	        this.releaseUrl = source["releaseUrl"];
	        this.publishedAt = source["publishedAt"];
	        this.notes = source["notes"];
	        this.prerelease = source["prerelease"];
	        this.assets = this.convertValues(source["assets"], ReleaseAsset);
	        this.suggestedAsset = this.convertValues(source["suggestedAsset"], ReleaseAsset);
	        this.checkedAt = source["checkedAt"];
	        this.fromCache = source["fromCache"];
	        this.error = source["error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

